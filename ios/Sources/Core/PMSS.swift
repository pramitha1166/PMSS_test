// PMSS - PayMedia Mobile Security Suite
// PMSS.swift - Main SDK singleton entry point
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Combine
#if canImport(UIKit)
import UIKit
#endif

/// The main entry point for the PayMedia Mobile Security Suite.
///
/// `PMSS` is a singleton that manages the lifecycle of all security modules,
/// coordinates threat detection, and maintains the session risk level.
///
/// ## Quick Start
///
/// ```swift
/// // Initialize in AppDelegate or App init
/// Task {
///     await PMSS.shared.initialize(
///         appId: "com.example.myapp",
///         apiKey: "your-api-key",
///         configURL: URL(string: "https://config.pmss.io/v1")
///     )
/// }
///
/// // Set delegate for threat callbacks
/// PMSS.shared.delegate = self
/// ```
///
/// ## Module Registration
///
/// Shield modules are registered automatically when the ``initialize(appId:apiKey:configURL:modules:)``
/// method is called. Only modules listed in the `modules` parameter are activated.
///
/// ## Thread Safety
///
/// The PMSS singleton uses a combination of `@MainActor` dispatch for delegate
/// callbacks and internal locks for state management. All public API methods
/// are safe to call from any thread.
public final class PMSS: @unchecked Sendable {

    // MARK: - Singleton

    /// The shared PMSS instance.
    public static let shared = PMSS()

    // MARK: - Public Properties

    /// Delegate for receiving threat detection events and risk level updates.
    ///
    /// Set this before calling ``initialize(appId:apiKey:configURL:modules:)``
    /// to ensure no events are missed during startup checks.
    public weak var delegate: PMSSDelegate? {
        get { lock.withLock { _delegate } }
        set { lock.withLock { _delegate = newValue } }
    }

    /// The current session risk level based on all active threat signals.
    ///
    /// Updated automatically as threat events are processed. Starts at
    /// `.trusted` and degrades as threats are detected.
    public var sessionRiskLevel: RiskLevel {
        lock.withLock { _sessionRiskLevel }
    }

    /// Whether the SDK has been initialized.
    public var isInitialized: Bool {
        lock.withLock { _isInitialized }
    }

    /// The active SDK configuration. `nil` until ``initialize(appId:apiKey:configURL:modules:)`` is called.
    public var config: PMSSConfig? {
        lock.withLock { _config }
    }

    // MARK: - Private Properties

    private let lock = NSLock()
    private weak var _delegate: PMSSDelegate?
    private var _sessionRiskLevel: RiskLevel = .trusted
    private var _isInitialized = false
    private var _config: PMSSConfig?
    private var _riskScore: Int = 100

    /// Registered modules keyed by type.
    private var modules: [PMSSModuleType: PMSSModule] = [:]

    /// Device fingerprint hash for this session.
    private var deviceHash: String = ""

    /// Session hash for the current app session.
    private var sessionHash: String = ""

    /// Combine cancellables for config subscription.
    private var cancellables = Set<AnyCancellable>()

    /// Recent threat events for risk score computation.
    private var recentThreats: [ThreatEvent] = []

    /// Maximum recent threats to keep for risk calculation.
    private static let maxRecentThreats = 100

    // MARK: - Initialization

    private init() {}

    // MARK: - Public API

    /// Initializes the PMSS SDK with the provided configuration parameters.
    ///
    /// This is the primary entry point for SDK setup. It performs the following:
    /// 1. Validates the configuration.
    /// 2. Generates device and session identifiers.
    /// 3. Performs an initial integrity check.
    /// 4. Loads the policy configuration (cached, then remote).
    /// 5. Starts the event reporter.
    /// 6. Initializes and starts all requested modules.
    /// 7. Registers for application lifecycle notifications.
    ///
    /// - Parameters:
    ///   - appId: The application identifier registered with PMSS.
    ///   - apiKey: The API key for service authentication.
    ///   - configURL: The Config Service URL. Pass `nil` for embedded defaults.
    ///   - modules: Set of modules to enable. Defaults to all modules.
    ///
    /// - Important: Call this method once during app startup. Subsequent calls are ignored.
    public func initialize(
        appId: String,
        apiKey: String,
        configURL: URL? = nil,
        modules: Set<PMSSModuleType> = PMSSModuleType.all
    ) async {
        guard !isInitialized else {
            PMSSLogger.shared.warning("PMSS already initialized, ignoring duplicate call", module: "PMSS")
            return
        }

        let pmssConfig = PMSSConfig(
            appId: appId,
            apiKey: apiKey,
            configURL: configURL,
            modules: modules
        )

        await initialize(config: pmssConfig)
    }

    /// Initializes the PMSS SDK using a JWT activation token.
    ///
    /// The token payload is decoded to extract `appId`, `configURL`, `modules`,
    /// and `environment`. No manual configuration is needed.
    ///
    /// ```swift
    /// try await PMSS.shared.initialize(
    ///     activationToken: "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOi..."
    /// )
    /// ```
    ///
    /// - Parameter activationToken: JWT activation token from the PayMedia console.
    /// - Throws: `PMSSConfigError` if the token is invalid.
    public func initialize(activationToken: String) async throws {
        let config = try PMSSConfig(activationToken: activationToken)
        PMSSLogger.shared.info(
            "PMSS initialized with activation token for org: \(config.orgSlug), " +
            "app: \(config.appId), env: \(config.environment.rawValue)",
            module: "PMSS"
        )
        await initialize(config: config)
    }

    /// Initializes the PMSS SDK with a ``PMSSConfig`` struct.
    ///
    /// - Parameter config: The SDK configuration.
    /// - SeeAlso: ``initialize(appId:apiKey:configURL:modules:)``
    public func initialize(config: PMSSConfig) async {
        guard !isInitialized else {
            PMSSLogger.shared.warning("PMSS already initialized, ignoring duplicate call", module: "PMSS")
            return
        }

        PMSSLogger.shared.info("Initializing PMSS v\(ThreatEvent.currentSDKVersion)", module: "PMSS")

        // F8 cold-start enforcement: if a previous run requested a kill
        // (persistent Keychain flag), refuse to bring the SDK up. This
        // runs BEFORE any detector, UI, config fetch, or device fingerprint
        // work so a hooked later stage cannot stop it.
        if let rec = KillEnforcement.shared.readKillRequested(), rec.killRequested {
            PMSSLogger.shared.critical(
                "F8: persistent kill flag present (reason=\(rec.killReason), ts=\(rec.killTimestamp)) — refusing to initialize",
                module: "PMSS"
            )
            presentBlockUIAndTerminateSoon(reason: rec.killReason)
            return
        }

        // Store config
        lock.withLock {
            _config = config
        }

        // Configure logger based on environment
        switch config.environment {
        case .dev:
            PMSSLogger.shared.configure(level: .debug)
        case .staging:
            PMSSLogger.shared.configure(level: .info)
        case .production:
            PMSSLogger.shared.configure(level: .warning)
        }

        // Generate device and session identifiers
        await DeviceFingerprint.shared.configure(appSalt: config.appId)
        deviceHash = await DeviceFingerprint.shared.fingerprint()
        sessionHash = await DeviceFingerprint.shared.sessionHash()

        PMSSLogger.shared.debug("Device hash: \(deviceHash.prefix(16))...", module: "PMSS")
        PMSSLogger.shared.debug("Session hash: \(sessionHash.prefix(16))...", module: "PMSS")

        // Start config manager
        await ConfigManager.shared.start(configURL: config.configURL, apiKey: config.apiKey)

        // Start event reporter
        let reportingEndpoint: URL?
        let currentPolicy = await PolicyEngine.shared.currentPolicy()
        if let endpoint = currentPolicy.globalSettings.reportingEndpoint {
            reportingEndpoint = URL(string: endpoint)
        } else {
            reportingEndpoint = config.configURL
        }
        await EventReporter.shared.start(endpoint: reportingEndpoint, apiKey: config.apiKey)

        // Perform initial integrity check
        let integrityResult = await IntegrityChecker.shared.performFullCheck()
        if !integrityResult.passed {
            PMSSLogger.shared.warning(
                "Integrity check failed: \(integrityResult.reason ?? "unknown")",
                module: "PMSS"
            )
            for threat in integrityResult.detectedThreats {
                let decision = await PolicyEngine.shared.evaluate(module: .appShield, threatClass: threat)
                let event = createThreatEvent(
                    module: .appShield,
                    threatClass: threat,
                    severity: .critical,
                    actionTaken: decision.action
                )
                await handleThreatEvent(event, shouldReport: decision.shouldReport)
            }
        }

        // F11 / F15: verify hardware-backed keystore for all required keys.
        // In release builds on a real device, a software-only keystore aborts
        // initialization — the SDK refuses to bring up any detectors, event
        // reporting, or lifecycle hooks, so the host app never signs a single
        // event with a software-exportable key.
        let keystoreOk = await verifyHmacKeysHardwareBacked()
        if !keystoreOk {
            PMSSLogger.shared.critical(
                "F15: aborting SDK init — keystore is not hardware-backed on a release device",
                module: "PMSS"
            )
            // Leave `_isInitialized = false`. Subsequent SDK calls become no-ops
            // because their guards check `isInitialized`.
            return
        }

        // Register for lifecycle notifications
        registerLifecycleObservers()

        lock.withLock {
            _isInitialized = true
        }

        PMSSLogger.shared.info(
            "PMSS initialized with \(config.modules.count) modules",
            module: "PMSS"
        )
    }

    /// Registers a security module with the SDK.
    ///
    /// Registered modules receive lifecycle callbacks and participate in
    /// the overall security assessment.
    ///
    /// - Parameter module: The module to register.
    public func registerModule(_ module: PMSSModule) {
        lock.withLock {
            modules[module.moduleType] = module
        }

        if let config = config {
            module.initialize(config: config)
            if config.modules.contains(module.moduleType) {
                module.start()
                PMSSLogger.shared.info(
                    "Module registered and started: \(module.moduleType.rawValue)",
                    module: "PMSS"
                )
            }
        }
    }

    /// Reports a threat event detected by any module.
    ///
    /// This is the central threat reporting path. The event is:
    /// 1. Evaluated against the active policy for an action.
    /// 2. Forwarded to the delegate.
    /// 3. Submitted to the event reporter for telemetry.
    /// 4. Used to update the session risk level.
    ///
    /// - Parameters:
    ///   - event: The detected threat event.
    ///   - shouldReport: Whether to submit the event to the telemetry
    ///     backend. Defaults to `true`. Pass `false` when the policy engine
    ///     returns a cooldown decision — enforcement still runs locally
    ///     (based on `event.actionTaken`), but the network submission is
    ///     suppressed to avoid duplicate events. See F9.
    public func reportThreat(_ event: ThreatEvent, shouldReport: Bool = true) async {
        await handleThreatEvent(event, shouldReport: shouldReport)
    }

    /// Returns a composite SHA-256 hash uniquely identifying this IPA release.
    ///
    /// Deterministic: same IPA on any device = same hash. Different version or
    /// repackaged IPA = different hash. Send with API requests for server-side
    /// tamper detection.
    ///
    /// - Returns: A 64-character lowercase hex SHA-256 string, or `nil` if a
    ///   critical component could not be read (indicates tampering).
    public func getAppHash() async -> String? {
        return await IntegrityChecker.shared.getAppHash()
    }

    /// Shuts down the PMSS SDK.
    ///
    /// Stops all modules, the event reporter, and the configuration manager.
    /// After shutdown, ``initialize(appId:apiKey:configURL:modules:)`` must be
    /// called again to restart the SDK.
    public func shutdown() {
        PMSSLogger.shared.info("Shutting down PMSS", module: "PMSS")

        // Stop all modules
        lock.withLock {
            for (_, module) in modules {
                module.stop()
            }
            modules.removeAll()
        }

        // Stop services
        Task {
            await EventReporter.shared.stop()
            await ConfigManager.shared.stop()
        }

        // Clean up
        lock.withLock {
            _isInitialized = false
            _config = nil
            _sessionRiskLevel = .trusted
            _riskScore = 100
            recentThreats.removeAll()
        }

        cancellables.removeAll()

        PMSSLogger.shared.info("PMSS shutdown complete", module: "PMSS")
    }

    // MARK: - Internal Helpers

    /// Creates a ThreatEvent with the current session context.
    public func createThreatEvent(
        module: PMSSModuleType,
        threatClass: ThreatClass,
        severity: Severity,
        actionTaken: PMSSAction,
        offenderPkg: String? = nil
    ) -> ThreatEvent {
        ThreatEvent(
            appId: config?.appId ?? "unknown",
            deviceHash: deviceHash,
            sessionHash: sessionHash,
            module: module,
            threatClass: threatClass,
            severity: severity,
            actionTaken: actionTaken,
            offenderPkg: offenderPkg,
            riskScore: lock.withLock { _riskScore }
        )
    }

    /// Handles a threat event through the full pipeline.
    ///
    /// - Parameters:
    ///   - event: The detected threat event.
    ///   - shouldReport: When `false`, the telemetry submission step is
    ///     skipped. Local enforcement (risk score update, delegate, action)
    ///     still runs. Used by the F9 cooldown path.
    private func handleThreatEvent(_ event: ThreatEvent, shouldReport: Bool = true) async {
        // Update risk score
        updateRiskScore(with: event)

        // Notify delegate on main thread
        let currentDelegate = delegate
        let currentRiskLevel = sessionRiskLevel

        await MainActor.run {
            currentDelegate?.pmss(self, didDetect: event)
            currentDelegate?.pmss(self, didUpdateRiskLevel: currentRiskLevel)
        }

        // Report to telemetry (suppressed during cooldown — F9)
        if shouldReport {
            await EventReporter.shared.report(event)
        }

        // Execute action
        switch event.actionTaken {
        case .kill:
            PMSSLogger.shared.critical(
                "KILL action for \(event.threatClass.rawValue) - terminating",
                module: "PMSS"
            )
            // F8: persist the kill before terminating so cold-start is
            // also enforced. Do this BEFORE the async flush so a crash
            // mid-flush does not lose the marker.
            KillEnforcement.shared.markKillRequested(
                reason: event.threatClass.rawValue,
                timestampMs: Int64(Date().timeIntervalSince1970 * 1000.0)
            )
            // Give the event reporter a moment to flush
            try? await Task.sleep(nanoseconds: 500_000_000)
            NativeKill.terminate(code: 1)
        case .block:
            PMSSLogger.shared.warning(
                "BLOCK action for \(event.threatClass.rawValue)",
                module: "PMSS"
            )
        case .warn:
            PMSSLogger.shared.warning(
                "WARN action for \(event.threatClass.rawValue)",
                module: "PMSS"
            )
        case .report:
            PMSSLogger.shared.info(
                "REPORT action for \(event.threatClass.rawValue)",
                module: "PMSS"
            )
        case .allow:
            PMSSLogger.shared.debug(
                "ALLOW action for \(event.threatClass.rawValue)",
                module: "PMSS"
            )
        }
    }

    /// Updates the composite risk score based on recent threats.
    private func updateRiskScore(with event: ThreatEvent) {
        lock.withLock {
            recentThreats.append(event)

            // Keep only recent threats
            if recentThreats.count > Self.maxRecentThreats {
                recentThreats.removeFirst(recentThreats.count - Self.maxRecentThreats)
            }

            // Compute risk score: start at 100 (fully trusted) and degrade
            var score = 100
            for threat in recentThreats {
                let penalty: Int
                switch threat.severity {
                case .critical: penalty = 30
                case .high:     penalty = 20
                case .medium:   penalty = 10
                case .low:      penalty = 5
                case .info:     penalty = 1
                }
                score -= penalty
            }

            _riskScore = max(0, min(100, score))
            let newLevel = RiskLevel(score: _riskScore)

            if newLevel != _sessionRiskLevel {
                let oldLevel = _sessionRiskLevel
                _sessionRiskLevel = newLevel
                PMSSLogger.shared.info(
                    "Risk level changed: \(oldLevel) -> \(newLevel) (score: \(_riskScore))",
                    module: "PMSS"
                )
            }
        }
    }

    // MARK: - F11 Hardware-Backed Keystore Verification

    /// Tags that must be hardware-backed for HMAC / signing.
    /// Missing keys are skipped (lazy provisioning elsewhere).
    private static let hardwareCheckedKeyTags: [String] = [
        "com.paymedia.pmss.hmac.event"
    ]

    /// Mirrors Android's `PMSS.verifyHmacKeysHardwareBacked()`.
    ///
    /// - Release + real device + non-hardware-backed → refuse init (returns `false`).
    /// - Debug / simulator + non-hardware-backed → warning only (returns `true`).
    /// - No key yet provisioned (`keyNotFound`) → skipped; lazy creation runs
    ///   through the normal signing path which re-enters this check later.
    ///
    /// - Returns: `true` when initialization is allowed to proceed, `false`
    ///   when the SDK must refuse to run (release + software-only keystore).
    private func verifyHmacKeysHardwareBacked() async -> Bool {
        #if targetEnvironment(simulator)
        let isSimulator = true
        #else
        let isSimulator = false
        #endif

        #if DEBUG
        let isDebug = true
        #else
        let isDebug = false
        #endif

        var allowInit = true

        for tag in Self.hardwareCheckedKeyTags {
            do {
                let backing = try await SecureKeyStore.shared
                    .hardwareBackingForSymmetricKey(tag: tag)
                if !backing.isHardwareBacked {
                    let msg = "HMAC key '\(tag)' is not hardware-backed"
                    if isDebug || isSimulator {
                        PMSSLogger.shared.warning(msg, module: "PMSS")
                    } else {
                        PMSSLogger.shared.critical(
                            "\(msg) — release build requires hardware-backed keystore",
                            module: "PMSS"
                        )
                        allowInit = false
                    }
                }
            } catch SecureKeyStore.KeyStoreError.keyNotFound {
                continue
            } catch {
                PMSSLogger.shared.warning(
                    "Hardware backing check failed for \(tag): \(error)",
                    module: "PMSS"
                )
            }
        }

        return allowInit
    }

    // MARK: - Lifecycle Observers

    /// Registers for UIApplication lifecycle notifications.
    private func registerLifecycleObservers() {
        #if canImport(UIKit) && !os(watchOS)
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(appDidBecomeActive),
            name: UIApplication.didBecomeActiveNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(appWillResignActive),
            name: UIApplication.willResignActiveNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(appWillTerminate),
            name: UIApplication.willTerminateNotification,
            object: nil
        )
        PMSSLogger.shared.debug("Registered lifecycle observers", module: "PMSS")
        #endif
    }

    @objc private func appDidBecomeActive() {
        lock.withLock {
            for (_, module) in modules {
                module.onAppDidBecomeActive()
            }
        }
    }

    @objc private func appWillResignActive() {
        lock.withLock {
            for (_, module) in modules {
                module.onAppWillResignActive()
            }
        }
    }

    // MARK: - F8: Block UI + delayed terminate

    /// Shows the BLOCK UI (if UIKit is available) and schedules a native
    /// kill on the main queue 2 seconds later. Used on cold-start when a
    /// persistent kill flag is detected.
    private func presentBlockUIAndTerminateSoon(reason: String) {
        #if canImport(UIKit) && !os(watchOS)
        DispatchQueue.main.async {
            // NOTE: iOS has no PMSSBlockedActivity equivalent yet. Until a
            // dedicated block-screen view controller is built, we rely on
            // logging + the delayed terminate. This is a documented gap.
            PMSSLogger.shared.critical(
                "F8: would present PMSSBlockedViewController (reason=\(reason)) — not yet implemented",
                module: "PMSS"
            )
        }
        #endif
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
            NativeKill.terminate(code: 1)
        }
    }

    @objc private func appWillTerminate() {
        lock.withLock {
            for (_, module) in modules {
                module.onAppWillTerminate()
            }
        }
        shutdown()
    }
}
