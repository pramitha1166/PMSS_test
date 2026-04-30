// PMSS - PayMedia Mobile Security Suite
// DeviceShieldModule.swift - Device security posture assessment module
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core

/// DeviceShield module that assesses device trustworthiness and produces
/// a Device Trust Score (0-100) for iOS devices.
///
/// DeviceShield evaluates eight weighted signals to compute a composite
/// trust score:
///
/// - **Jailbreak detection** (25%): Multi-signal jailbreak assessment
/// - **OS version currency** (15%): How current the iOS version is
/// - **App install source** (15%): App Store vs sideloaded
/// - **Screen lock configuration** (10%): Passcode and biometric availability
/// - **Developer mode** (10%): Not applicable on iOS (always 100)
/// - **Hardware security** (10%): Secure Enclave availability
/// - **Known threats** (10%): Threat indicator cross-referencing
/// - **Network security** (5%): Connection type and VPN status
///
/// The module also integrates Apple App Attest and DeviceCheck for
/// hardware-backed attestation.
///
/// ## Usage
///
/// ```swift
/// let module = DeviceShieldModule(config: .default)
/// PMSS.shared.registerModule(module)
///
/// // Query current trust score
/// let score = await module.currentTrustScore
/// ```
///
/// ## Thread Safety
///
/// The module uses `@unchecked Sendable` with an `NSLock` for state
/// protection. The ``DeviceTrustScorer`` is an actor for serialized
/// signal evaluation. Periodic refresh runs on a background task.
public final class DeviceShieldModule: PMSSModule, @unchecked Sendable {

    // MARK: - PMSSModule

    /// The module type identifier.
    public let moduleType: PMSSModuleType = .deviceShield

    /// Whether the module is actively monitoring.
    public var isRunning: Bool {
        lock.withLock { _isRunning }
    }

    // MARK: - Public Properties

    /// The most recently computed Device Trust Score.
    ///
    /// Returns `nil` if no score has been computed yet (before the first
    /// refresh completes after ``start()``).
    public var currentTrustScore: DeviceTrustScore? {
        lock.withLock { _currentScore }
    }

    /// The DeviceShield-specific configuration.
    public let deviceShieldConfig: DeviceShieldConfig

    // MARK: - Internal Components (visible for testing)

    /// The trust scorer that computes composite scores.
    internal let scorer: DeviceTrustScorer

    /// The App Attest manager for hardware attestation.
    internal let appAttestManager: AppAttestManager

    /// The DeviceCheck manager for device token operations.
    internal let deviceCheckManager: DeviceCheckManager

    // MARK: - Private State

    private let lock = NSLock()
    private var _isRunning = false
    private var _currentScore: DeviceTrustScore?
    private var _pmssConfig: PMSSConfig?
    private var refreshTask: Task<Void, Never>?

    // MARK: - Initialization

    /// Creates a new DeviceShield module with the specified configuration.
    ///
    /// - Parameters:
    ///   - config: DeviceShield-specific configuration. Defaults to ``DeviceShieldConfig/default``.
    ///   - scorer: Custom trust scorer. If `nil`, creates one from the config.
    ///   - appAttestManager: Custom App Attest manager. Defaults to a new instance.
    ///   - deviceCheckManager: Custom DeviceCheck manager. Defaults to a new instance.
    public init(
        config: DeviceShieldConfig = .default,
        scorer: DeviceTrustScorer? = nil,
        appAttestManager: AppAttestManager = AppAttestManager(),
        deviceCheckManager: DeviceCheckManager = DeviceCheckManager()
    ) {
        self.deviceShieldConfig = config
        self.scorer = scorer ?? DeviceTrustScorer(config: config)
        self.appAttestManager = appAttestManager
        self.deviceCheckManager = deviceCheckManager
    }

    // MARK: - PMSSModule Lifecycle

    /// Initializes the module with the SDK configuration.
    ///
    /// Stores the SDK configuration for threat event creation.
    /// Does not start active monitoring.
    ///
    /// - Parameter config: The SDK configuration.
    public func initialize(config: PMSSConfig) {
        lock.withLock {
            _pmssConfig = config
        }

        PMSSLogger.shared.info(
            "DeviceShield initialized (refresh interval: \(deviceShieldConfig.scoreRefreshInterval)s)",
            module: "DeviceShield"
        )
    }

    /// Starts active device monitoring and periodic trust score refresh.
    ///
    /// Performs an immediate trust score computation, then schedules periodic
    /// refreshes at the configured interval.
    public func start() {
        guard !isRunning else {
            PMSSLogger.shared.warning("DeviceShield already running", module: "DeviceShield")
            return
        }

        lock.withLock {
            _isRunning = true
        }

        PMSSLogger.shared.info("DeviceShield started", module: "DeviceShield")

        // Start periodic refresh
        startRefreshLoop()
    }

    /// Stops device monitoring and cancels the periodic refresh.
    public func stop() {
        refreshTask?.cancel()
        refreshTask = nil

        lock.withLock {
            _isRunning = false
        }

        PMSSLogger.shared.info("DeviceShield stopped", module: "DeviceShield")
    }

    /// Called when the app transitions to the foreground.
    ///
    /// Triggers an immediate trust score refresh to detect any changes
    /// that occurred while the app was in the background.
    public func onAppDidBecomeActive() {
        guard isRunning else { return }

        PMSSLogger.shared.debug("DeviceShield: app became active, refreshing score", module: "DeviceShield")

        Task {
            await refreshTrustScore()
        }
    }

    /// Called when the app transitions to the background.
    public func onAppWillResignActive() {
        // No special action needed; the refresh task continues in background
    }

    /// Called when the app is about to terminate.
    ///
    /// Cancels the refresh task and logs the final trust score.
    public func onAppWillTerminate() {
        refreshTask?.cancel()
        refreshTask = nil

        if let score = currentTrustScore {
            PMSSLogger.shared.info(
                "DeviceShield terminating. Final trust score: \(score.overallScore) (\(score.riskLevel))",
                module: "DeviceShield"
            )
        }
    }

    // MARK: - Public API

    /// Forces an immediate trust score refresh.
    ///
    /// Use this when a significant device state change is expected
    /// (e.g., after a network change or app reinstall).
    ///
    /// - Returns: The newly computed ``DeviceTrustScore``.
    @discardableResult
    public func refreshTrustScore() async -> DeviceTrustScore {
        let score = await scorer.computeScore()

        let previousScore = lock.withLock { _currentScore }
        lock.withLock {
            _currentScore = score
        }

        // Report threats based on the score breakdown
        await reportDetectedThreats(score: score)

        // Log significant score changes
        if let previous = previousScore {
            let delta = abs(score.overallScore - previous.overallScore)
            if delta >= 10 {
                PMSSLogger.shared.info(
                    "Trust score changed significantly: \(previous.overallScore) -> \(score.overallScore) (delta: \(delta))",
                    module: "DeviceShield"
                )
            }
        }

        return score
    }

    /// Performs App Attest key generation and attestation.
    ///
    /// Generates a key pair, attests it with Apple, and optionally
    /// verifies it with the backend.
    ///
    /// - Parameter serverChallenge: Challenge data from the server for attestation.
    /// - Returns: An ``AppAttestResult`` with the attestation outcome.
    public func performAppAttestation(serverChallenge: Data) async -> AppAttestResult {
        guard deviceShieldConfig.enableAppAttest else {
            return AppAttestResult(
                status: .unsupported,
                keyId: nil,
                details: "App Attest is disabled in configuration"
            )
        }

        // Step 1: Generate key if not already done
        let keyResult = await appAttestManager.generateKey()
        guard keyResult.status == .keyGenerated else {
            return keyResult
        }

        // Step 2: Attest the key with Apple
        let clientDataHash = AppAttestManager.hashClientData(serverChallenge)
        let attestResult = await appAttestManager.attestKey(clientDataHash: clientDataHash)

        return attestResult
    }

    /// Generates a DeviceCheck token for backend verification.
    ///
    /// - Returns: A ``DeviceCheckResult`` with the token.
    public func generateDeviceCheckToken() async -> DeviceCheckResult {
        guard deviceShieldConfig.enableDeviceCheck else {
            return DeviceCheckResult(
                status: .unsupported,
                token: nil,
                details: "DeviceCheck is disabled in configuration"
            )
        }

        return await deviceCheckManager.generateToken()
    }

    // MARK: - Private

    /// Starts the periodic trust score refresh loop.
    private func startRefreshLoop() {
        refreshTask?.cancel()

        refreshTask = Task { [weak self] in
            guard let self = self else { return }

            // Perform initial score computation immediately
            await self.refreshTrustScore()

            // Then refresh periodically
            while !Task.isCancelled {
                let interval = self.deviceShieldConfig.scoreRefreshInterval
                try? await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000))

                guard !Task.isCancelled else { break }

                await self.refreshTrustScore()
            }
        }
    }

    /// Reports detected threats as ThreatEvents to the SDK.
    private func reportDetectedThreats(score: DeviceTrustScore) async {
        guard let config = lock.withLock({ _pmssConfig }) else { return }

        // Jailbreak detection
        if score.jailbreakResult.isJailbroken {
            let decision = await PolicyEngine.shared.evaluate(
                module: .deviceShield,
                threatClass: .jailbreakDetected
            )
            let event = ThreatEvent(
                appId: config.appId,
                deviceHash: await DeviceFingerprint.shared.fingerprint(),
                sessionHash: await DeviceFingerprint.shared.sessionHash(),
                module: .deviceShield,
                threatClass: .jailbreakDetected,
                severity: .critical,
                actionTaken: decision.action,
                riskScore: score.overallScore
            )
            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }

        // Outdated OS
        if score.osVersionResult.score <= 50 {
            let decision = await PolicyEngine.shared.evaluate(
                module: .deviceShield,
                threatClass: .osOutdated
            )
            let event = ThreatEvent(
                appId: config.appId,
                deviceHash: await DeviceFingerprint.shared.fingerprint(),
                sessionHash: await DeviceFingerprint.shared.sessionHash(),
                module: .deviceShield,
                threatClass: .osOutdated,
                severity: score.osVersionResult.score <= 20 ? .high : .medium,
                actionTaken: decision.action,
                riskScore: score.overallScore
            )
            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }

        // Sideloaded app
        if score.installSourceResult.source == .sideloaded || score.installSourceResult.source == .unknown {
            let decision = await PolicyEngine.shared.evaluate(
                module: .deviceShield,
                threatClass: .sideloadedApp
            )
            let event = ThreatEvent(
                appId: config.appId,
                deviceHash: await DeviceFingerprint.shared.fingerprint(),
                sessionHash: await DeviceFingerprint.shared.sessionHash(),
                module: .deviceShield,
                threatClass: .sideloadedApp,
                severity: .low,
                actionTaken: decision.action,
                riskScore: score.overallScore
            )
            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }

        // No screen lock
        if score.screenLockResult.score == 0 {
            let decision = await PolicyEngine.shared.evaluate(
                module: .deviceShield,
                threatClass: .noScreenLock
            )
            let event = ThreatEvent(
                appId: config.appId,
                deviceHash: await DeviceFingerprint.shared.fingerprint(),
                sessionHash: await DeviceFingerprint.shared.sessionHash(),
                module: .deviceShield,
                threatClass: .noScreenLock,
                severity: .medium,
                actionTaken: decision.action,
                riskScore: score.overallScore
            )
            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }

        // No hardware security module
        if !score.secureEnclaveResult.isAvailable {
            let decision = await PolicyEngine.shared.evaluate(
                module: .deviceShield,
                threatClass: .noHsm
            )
            let event = ThreatEvent(
                appId: config.appId,
                deviceHash: await DeviceFingerprint.shared.fingerprint(),
                sessionHash: await DeviceFingerprint.shared.sessionHash(),
                module: .deviceShield,
                threatClass: .noHsm,
                severity: .medium,
                actionTaken: decision.action,
                riskScore: score.overallScore
            )
            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }

        // Insecure network
        if score.networkSecurityResult.score <= 30 {
            let decision = await PolicyEngine.shared.evaluate(
                module: .deviceShield,
                threatClass: .insecureNetwork
            )
            let event = ThreatEvent(
                appId: config.appId,
                deviceHash: await DeviceFingerprint.shared.fingerprint(),
                sessionHash: await DeviceFingerprint.shared.sessionHash(),
                module: .deviceShield,
                threatClass: .insecureNetwork,
                severity: .medium,
                actionTaken: decision.action,
                riskScore: score.overallScore
            )
            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }
    }
}
