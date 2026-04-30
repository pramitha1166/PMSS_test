// PMSS - PayMedia Mobile Security Suite
// CryptoShieldModule.swift - CryptoShield module implementation
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core

/// The CryptoShield module provides comprehensive cryptographic security for iOS applications.
///
/// CryptoShield enforces transport-layer and application-layer security through:
///
/// - **TLS Enforcement** - Validates App Transport Security configuration and monitors
///   for TLS protocol downgrades below the configured minimum (default: TLS 1.3).
/// - **Certificate Pinning** - SPKI hash-based certificate pinning with primary and
///   backup pin support, preventing man-in-the-middle attacks.
/// - **Secure Channel** - Application-layer encryption using ECDH key agreement,
///   HKDF-SHA256 key derivation, and AES-256-GCM payload encryption with replay prevention.
/// - **Secure Storage** - Keychain-backed, AES-256-GCM encrypted key-value storage
///   with device-bound access control.
/// - **Memory Protection** - Automatic zeroing of sensitive data, clipboard clearing,
///   and background state clearing.
///
/// ## Lifecycle
///
/// ```swift
/// let module = CryptoShieldModule(config: CryptoShieldConfig(
///     minimumTLSVersion: .v1_3,
///     pinnedDomains: [
///         PinnedDomain(
///             hostname: "api.paymedia.lk",
///             spkiHashes: ["primary-hash", "backup-hash"],
///             includeSubdomains: true
///         )
///     ]
/// ))
/// PMSS.shared.registerModule(module)
/// ```
///
/// ## Thread Safety
///
/// `CryptoShieldModule` uses an internal lock for state management and delegates
/// detection work to child components. All ``PMSSModule`` callbacks are safe
/// to invoke from any thread.
public final class CryptoShieldModule: PMSSModule, @unchecked Sendable {

    // MARK: - PMSSModule Conformance

    /// The module type identifier.
    public let moduleType: PMSSModuleType = .cryptoShield

    /// Whether the module is actively monitoring.
    public var isRunning: Bool {
        lock.withLock { _isRunning }
    }

    // MARK: - Properties

    /// Module-specific configuration.
    private let cryptoShieldConfig: CryptoShieldConfig

    /// SDK configuration, set during initialization.
    private var sdkConfig: PMSSConfig?

    /// Internal lock for thread-safe state management.
    private let lock = NSLock()

    /// Whether the module has been started.
    private var _isRunning = false

    /// Background task for periodic scanning.
    private var periodicTask: Task<Void, Never>?

    /// Subsystem components.
    private let tlsEnforcer: TLSEnforcer
    private let certPinManager: CertificatePinManager
    private let memoryProtector: MemoryProtector

    /// Logger module name.
    private static let logModule = "CryptoShield"

    // MARK: - Initialization

    /// Creates a CryptoShield module with the given configuration.
    ///
    /// - Parameters:
    ///   - config: Module-specific configuration. Defaults to ``CryptoShieldConfig/default``.
    ///   - tlsEnforcer: TLS enforcer instance. Defaults to the shared instance.
    ///   - certPinManager: Certificate pin manager. Defaults to the shared instance.
    ///   - memoryProtector: Memory protector. Defaults to the shared instance.
    public init(
        config: CryptoShieldConfig = .default,
        tlsEnforcer: TLSEnforcer = .shared,
        certPinManager: CertificatePinManager = .shared,
        memoryProtector: MemoryProtector = .shared
    ) {
        self.cryptoShieldConfig = config
        self.tlsEnforcer = tlsEnforcer
        self.certPinManager = certPinManager
        self.memoryProtector = memoryProtector
    }

    // MARK: - PMSSModule Lifecycle

    /// Initializes the module with the SDK configuration.
    ///
    /// Configures TLS enforcement, certificate pinning, and memory protection
    /// subsystems. Runs an initial ATS validation scan.
    ///
    /// - Parameter config: The SDK configuration.
    public func initialize(config: PMSSConfig) {
        lock.withLock {
            sdkConfig = config
        }

        PMSSLogger.shared.info("Initializing CryptoShield module", module: Self.logModule)

        // Configure TLS enforcer
        if cryptoShieldConfig.enableTLSEnforcement {
            tlsEnforcer.configure(minimumVersion: cryptoShieldConfig.minimumTLSVersion)
        }

        // Configure certificate pinning
        if cryptoShieldConfig.enableCertificatePinning && !cryptoShieldConfig.pinnedDomains.isEmpty {
            certPinManager.configure(pinnedDomains: cryptoShieldConfig.pinnedDomains)

            // Set up pin failure callback
            certPinManager.onPinFailure = { [weak self] result in
                guard let self = self else { return }
                Task {
                    await self.handleCertPinFailure(result)
                }
            }
        }

        // Run initial ATS validation
        if cryptoShieldConfig.enableATSValidation {
            Task {
                await runATSValidation()
            }
        }
    }

    /// Starts active periodic monitoring.
    ///
    /// Begins periodic TLS and certificate pin validation scans, and
    /// starts memory protection monitoring.
    public func start() {
        lock.withLock {
            guard !_isRunning else { return }
            _isRunning = true
        }

        PMSSLogger.shared.info("CryptoShield started", module: Self.logModule)

        // Start memory protection
        if cryptoShieldConfig.enableMemoryProtection {
            memoryProtector.start(clipboardDelay: cryptoShieldConfig.clipboardClearDelay)
        }

        // Start periodic scanning
        if cryptoShieldConfig.enablePeriodicScanning {
            startPeriodicScanning()
        }
    }

    /// Stops active monitoring and cancels the periodic scan timer.
    public func stop() {
        lock.withLock {
            _isRunning = false
        }

        stopPeriodicScanning()

        if cryptoShieldConfig.enableMemoryProtection {
            memoryProtector.stop()
        }

        PMSSLogger.shared.info("CryptoShield stopped", module: Self.logModule)
    }

    /// Called when the app transitions to the foreground.
    ///
    /// Triggers an immediate re-scan of TLS settings.
    public func onAppDidBecomeActive() {
        PMSSLogger.shared.debug("App became active, triggering re-scan", module: Self.logModule)

        guard isRunning else { return }

        Task {
            await runAllDetectionChecks()
        }
    }

    /// Called when the app is about to enter the background.
    ///
    /// Memory protector clears sensitive data automatically via notification observers.
    public func onAppWillResignActive() {
        PMSSLogger.shared.debug("App will resign active", module: Self.logModule)
    }

    /// Called when the app is about to terminate.
    ///
    /// Stops all monitoring, tears down the secure channel, and releases resources.
    public func onAppWillTerminate() {
        PMSSLogger.shared.debug("App will terminate, stopping CryptoShield", module: Self.logModule)
        stop()

        // Tear down secure channel
        Task {
            await SecureChannel.shared.teardown()
        }
    }

    // MARK: - Detection Engine

    /// Runs all enabled security checks and reports any findings.
    internal func runAllDetectionChecks() async {
        PMSSLogger.shared.debug("Running all CryptoShield checks", module: Self.logModule)

        if cryptoShieldConfig.enableATSValidation {
            await runATSValidation()
        }

        if cryptoShieldConfig.enableTLSEnforcement {
            await checkTLSConfiguration()
        }

        PMSSLogger.shared.debug("All CryptoShield checks complete", module: Self.logModule)
    }

    // MARK: - ATS Validation

    /// Validates the App Transport Security configuration.
    private func runATSValidation() async {
        let result = tlsEnforcer.validateATSConfiguration()

        if !result.isSecure {
            for violation in result.violations {
                let threatClass: ThreatClass
                let severity: Severity

                if violation.description.contains("NSAllowsArbitraryLoads") {
                    threatClass = .cleartextTraffic
                    severity = .critical
                } else if violation.description.contains("InsecureHTTPLoads") {
                    threatClass = .cleartextTraffic
                    severity = .high
                } else if violation.description.contains("MinimumTLSVersion") {
                    threatClass = .tlsDowngrade
                    severity = .high
                } else if violation.description.contains("ForwardSecrecy") {
                    threatClass = .tlsDowngrade
                    severity = .medium
                } else {
                    threatClass = .tlsDowngrade
                    severity = violation.severity
                }

                let decision = await PolicyEngine.shared.evaluate(
                    module: .cryptoShield,
                    threatClass: threatClass
                )

                let event = makeThreatEvent(
                    threatClass: threatClass,
                    severity: severity,
                    actionTaken: decision.action
                )

                await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
            }
        }
    }

    // MARK: - TLS Configuration Check

    /// Checks TLS configuration for any cleartext or downgrade issues.
    private func checkTLSConfiguration() async {
        // Verify that SDK endpoints use HTTPS
        if let configURL = lock.withLock({ sdkConfig?.configURL }) {
            if !tlsEnforcer.isSecureURL(configURL) {
                PMSSLogger.shared.warning(
                    "SDK config URL uses cleartext HTTP: \(configURL)",
                    module: Self.logModule
                )

                let decision = await PolicyEngine.shared.evaluate(
                    module: .cryptoShield,
                    threatClass: .cleartextTraffic
                )

                let event = makeThreatEvent(
                    threatClass: .cleartextTraffic,
                    severity: .critical,
                    actionTaken: decision.action
                )

                await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
            }
        }
    }

    // MARK: - Certificate Pin Failure Handling

    /// Handles a certificate pin validation failure.
    private func handleCertPinFailure(_ result: CertificatePinManager.PinValidationResult) async {
        PMSSLogger.shared.warning(
            "Certificate pin failure for \(result.hostname): \(result.error ?? "unknown")",
            module: Self.logModule
        )

        let decision = await PolicyEngine.shared.evaluate(
            module: .cryptoShield,
            threatClass: .certPinFailure
        )

        let event = makeThreatEvent(
            threatClass: .certPinFailure,
            severity: .critical,
            actionTaken: decision.action
        )

        await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
    }

    // MARK: - Threat Event Construction

    /// Creates a ``ThreatEvent`` using the current SDK configuration context.
    private func makeThreatEvent(
        threatClass: ThreatClass,
        severity: Severity,
        actionTaken: PMSSAction
    ) -> ThreatEvent {
        let appId = PMSS.shared.config?.appId ?? "unknown"

        return ThreatEvent(
            appId: appId,
            deviceHash: "pending",
            sessionHash: "pending",
            module: .cryptoShield,
            threatClass: threatClass,
            severity: severity,
            actionTaken: actionTaken,
            riskScore: 0
        )
    }

    // MARK: - Public Accessors

    /// Returns the TLS enforcer managed by this module.
    public var tlsEnforcerInstance: TLSEnforcer {
        tlsEnforcer
    }

    /// Returns the certificate pin manager managed by this module.
    public var certPinManagerInstance: CertificatePinManager {
        certPinManager
    }

    /// Returns the memory protector managed by this module.
    public var memoryProtectorInstance: MemoryProtector {
        memoryProtector
    }

    /// Creates a URLSession configured with certificate pinning.
    ///
    /// - Parameter configuration: The URL session configuration. Defaults to `.default`.
    /// - Returns: A `URLSession` with pinning and TLS enforcement enabled.
    public func createSecureSession(
        configuration: URLSessionConfiguration = .default
    ) -> URLSession {
        return certPinManager.createPinnedSession(configuration: configuration)
    }

    // MARK: - Periodic Scanning

    /// Starts the periodic scanning background task.
    private func startPeriodicScanning() {
        stopPeriodicScanning()

        let interval = cryptoShieldConfig.scanInterval

        PMSSLogger.shared.debug(
            "Starting periodic scanning every \(Int(interval))s",
            module: Self.logModule
        )

        periodicTask = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000))
                } catch {
                    break
                }

                guard !Task.isCancelled else { break }
                guard let self = self, self.isRunning else { break }

                await self.runAllDetectionChecks()
            }
        }
    }

    /// Stops the periodic scanning background task.
    private func stopPeriodicScanning() {
        periodicTask?.cancel()
        periodicTask = nil
    }
}
