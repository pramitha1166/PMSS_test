// PMSS - PayMedia Mobile Security Suite
// AppShieldModule.swift - AppShield module implementation
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core

/// The AppShield module provides foundational hardening for iOS applications.
///
/// AppShield detects a broad range of reverse engineering and tampering threats:
///
/// - **Frida** - Dynamic instrumentation framework (agent injection, port scanning).
/// - **Substrate/Substitute/libhooker** - Method hooking and swizzling frameworks.
/// - **Debuggers** - LLDB, GDB, and other debugger attachment.
/// - **Simulators** - iOS Simulator environment detection.
/// - **Repackaging** - Code re-signing and bundle identity tampering.
/// - **Binary tampering** - Mach-O header, __TEXT segment, and code signature modification.
///
/// ## Lifecycle
///
/// ```swift
/// let module = AppShieldModule(config: AppShieldConfig(
///     pinnedTeamId: "ABCDE12345",
///     expectedBundleId: "com.example.myapp"
/// ))
/// PMSS.shared.registerModule(module)
/// ```
///
/// On initialization, all detection checks run immediately. When started,
/// periodic scanning re-runs checks at the configured interval (default 30s).
/// Foreground transitions also trigger an immediate re-scan.
///
/// ## Thread Safety
///
/// `AppShieldModule` uses an internal lock for state management and dispatches
/// detection work to a background queue. All ``PMSSModule`` callbacks are safe
/// to invoke from any thread.
public final class AppShieldModule: PMSSModule, @unchecked Sendable {

    // MARK: - PMSSModule Conformance

    /// The module type identifier.
    public let moduleType: PMSSModuleType = .appShield

    /// Whether the module is actively monitoring.
    public var isRunning: Bool {
        lock.withLock { _isRunning }
    }

    // MARK: - Properties

    /// Module-specific configuration.
    private let appShieldConfig: AppShieldConfig

    /// SDK configuration, set during initialization.
    private var sdkConfig: PMSSConfig?

    /// Internal lock for thread-safe state management.
    private let lock = NSLock()

    /// Whether the module has been started.
    private var _isRunning = false

    /// Timer for periodic scanning.
    private var scanTimer: Timer?

    /// Background task for periodic scanning.
    private var periodicTask: Task<Void, Never>?

    /// Detectors (injected for testability).
    private let fridaDetector: FridaDetector
    private let substrateDetector: SubstrateDetector
    private let debuggerDetector: DebuggerDetector
    private let simulatorDetector: SimulatorDetector
    private let repackagingDetector: RepackagingDetector
    private let tamperDetector: TamperDetector
    private let fishHookDetector: FishHookDetector
    private let msHookDetector: MSHookDetector

    /// Logger module name.
    private static let logModule = "AppShield"

    // MARK: - Initialization

    /// Creates an AppShield module with the given configuration.
    ///
    /// - Parameters:
    ///   - config: Module-specific configuration. Defaults to ``AppShieldConfig/default``.
    ///   - fridaDetector: Frida detector instance. Defaults to the shared instance.
    ///   - substrateDetector: Substrate detector instance. Defaults to the shared instance.
    ///   - debuggerDetector: Debugger detector instance. Defaults to the shared instance.
    ///   - simulatorDetector: Simulator detector instance. Defaults to the shared instance.
    ///   - repackagingDetector: Repackaging detector instance. Defaults to the shared instance.
    ///   - tamperDetector: Tamper detector instance. Defaults to the shared instance.
    public init(
        config: AppShieldConfig = .default,
        fridaDetector: FridaDetector = .shared,
        substrateDetector: SubstrateDetector = .shared,
        debuggerDetector: DebuggerDetector = .shared,
        simulatorDetector: SimulatorDetector = .shared,
        repackagingDetector: RepackagingDetector = .shared,
        tamperDetector: TamperDetector = .shared,
        fishHookDetector: FishHookDetector = .shared,
        msHookDetector: MSHookDetector = .shared
    ) {
        self.appShieldConfig = config
        self.fridaDetector = fridaDetector
        self.substrateDetector = substrateDetector
        self.debuggerDetector = debuggerDetector
        self.simulatorDetector = simulatorDetector
        self.repackagingDetector = repackagingDetector
        self.tamperDetector = tamperDetector
        self.fishHookDetector = fishHookDetector
        self.msHookDetector = msHookDetector
    }

    // MARK: - PMSSModule Lifecycle

    /// Initializes the module with the SDK configuration.
    ///
    /// Stores the SDK configuration and runs an initial full detection scan.
    /// This method is idempotent.
    ///
    /// - Parameter config: The SDK configuration.
    public func initialize(config: PMSSConfig) {
        lock.withLock {
            sdkConfig = config
        }

        PMSSLogger.shared.info("Initializing AppShield module", module: Self.logModule)

        // Run initial detection checks asynchronously
        Task {
            await runAllDetectionChecks()
        }

        // Deny debugger attachment proactively
        if appShieldConfig.enableDebuggerDetection {
            debuggerDetector.denyDebuggerAttachment()
        }
    }

    /// Starts active periodic monitoring.
    ///
    /// When ``AppShieldConfig/enablePeriodicScanning`` is `true`, this starts
    /// a background task that runs detection checks at the configured interval.
    public func start() {
        lock.withLock {
            guard !_isRunning else { return }
            _isRunning = true
        }

        PMSSLogger.shared.info("AppShield started", module: Self.logModule)

        guard appShieldConfig.enablePeriodicScanning else {
            PMSSLogger.shared.debug(
                "Periodic scanning disabled by configuration",
                module: Self.logModule
            )
            return
        }

        startPeriodicScanning()
    }

    /// Stops active monitoring and cancels the periodic scan timer.
    public func stop() {
        lock.withLock {
            _isRunning = false
        }

        stopPeriodicScanning()
        PMSSLogger.shared.info("AppShield stopped", module: Self.logModule)
    }

    /// Called when the app transitions to the foreground.
    ///
    /// Triggers an immediate re-scan of all detection checks.
    public func onAppDidBecomeActive() {
        PMSSLogger.shared.debug("App became active, triggering re-scan", module: Self.logModule)

        guard isRunning else { return }

        Task {
            await runAllDetectionChecks()
        }
    }

    /// Called when the app is about to enter the background.
    ///
    /// No special action is taken; periodic scanning continues if active.
    public func onAppWillResignActive() {
        PMSSLogger.shared.debug("App will resign active", module: Self.logModule)
    }

    /// Called when the app is about to terminate.
    ///
    /// Stops all monitoring and releases resources.
    public func onAppWillTerminate() {
        PMSSLogger.shared.debug("App will terminate, stopping AppShield", module: Self.logModule)
        stop()
    }

    // MARK: - Detection Engine

    /// Runs all enabled detection checks and reports any findings.
    ///
    /// Each detector runs independently. Detected threats are reported
    /// to the PMSS singleton for policy evaluation and telemetry.
    internal func runAllDetectionChecks() async {
        PMSSLogger.shared.debug("Running all detection checks", module: Self.logModule)

        if appShieldConfig.enableFridaDetection {
            await checkFrida()
        }

        if appShieldConfig.enableSubstrateDetection {
            await checkSubstrate()
        }

        if appShieldConfig.enableDebuggerDetection {
            await checkDebugger()
        }

        if appShieldConfig.enableSimulatorDetection {
            await checkSimulator()
        }

        if appShieldConfig.enableRepackagingDetection {
            await checkRepackaging()
        }

        if appShieldConfig.enableTamperDetection {
            await checkTamper()
        }

        if appShieldConfig.enableFishHookDetection {
            await checkFishHook()
        }

        if appShieldConfig.enableMSHookDetection {
            await checkMSHook()
        }

        PMSSLogger.shared.debug("All detection checks complete", module: Self.logModule)
    }

    // MARK: - Threat Event Construction

    /// Creates a ``ThreatEvent`` using the current SDK configuration context.
    ///
    /// Reads `appId`, `deviceHash`, and `sessionHash` from the PMSS singleton
    /// when available, falling back to placeholder values if the SDK has not
    /// been fully initialized.
    ///
    /// - Parameters:
    ///   - threatClass: The classification of the detected threat.
    ///   - severity: The severity of the threat.
    ///   - actionTaken: The policy action to apply.
    /// - Returns: A fully populated ``ThreatEvent``.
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
            module: .appShield,
            threatClass: threatClass,
            severity: severity,
            actionTaken: actionTaken,
            riskScore: 0
        )
    }

    // MARK: - Individual Detection Check Handlers

    /// Runs Frida detection and reports results.
    private func checkFrida() async {
        let result = fridaDetector.detect()

        if result.isDetected {
            let signalNames = result.triggeredSignals.map(\.rawValue).joined(separator: ", ")
            PMSSLogger.shared.warning(
                "Frida detected: \(signalNames)",
                module: Self.logModule
            )

            let decision = await PolicyEngine.shared.evaluate(
                module: .appShield,
                threatClass: .fridaDetected
            )

            let event = makeThreatEvent(
                threatClass: .fridaDetected,
                severity: .critical,
                actionTaken: decision.action
            )

            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }
    }

    /// Runs Substrate/hooking framework detection and reports results.
    private func checkSubstrate() async {
        let result = substrateDetector.detect()

        if result.isDetected {
            let signalNames = result.triggeredSignals.map(\.rawValue).joined(separator: ", ")
            PMSSLogger.shared.warning(
                "Hooking framework detected: \(signalNames)",
                module: Self.logModule
            )

            let decision = await PolicyEngine.shared.evaluate(
                module: .appShield,
                threatClass: .xposedDetected
            )

            let event = makeThreatEvent(
                threatClass: .xposedDetected,
                severity: .high,
                actionTaken: decision.action
            )

            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }
    }

    /// Runs debugger detection and reports results.
    private func checkDebugger() async {
        let result = debuggerDetector.detect()

        if result.isDetected {
            let signalNames = result.triggeredSignals.map(\.rawValue).joined(separator: ", ")
            PMSSLogger.shared.warning(
                "Debugger detected: \(signalNames)",
                module: Self.logModule
            )

            let decision = await PolicyEngine.shared.evaluate(
                module: .appShield,
                threatClass: .debuggerAttached
            )

            let event = makeThreatEvent(
                threatClass: .debuggerAttached,
                severity: .high,
                actionTaken: decision.action
            )

            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }
    }

    /// Runs simulator detection and reports results.
    private func checkSimulator() async {
        let result = simulatorDetector.detect()

        if result.isDetected {
            let signalNames = result.triggeredSignals.map(\.rawValue).joined(separator: ", ")

            // Determine severity based on debug build allowance
            let isDebug = simulatorDetector.isDebugBuild
            let severity: Severity
            if isDebug && appShieldConfig.simulatorAllowedInDebug {
                severity = .info
                PMSSLogger.shared.info(
                    "Simulator detected (allowed in debug): \(signalNames)",
                    module: Self.logModule
                )
            } else {
                severity = .medium
                PMSSLogger.shared.warning(
                    "Simulator detected: \(signalNames)",
                    module: Self.logModule
                )
            }

            let decision = await PolicyEngine.shared.evaluate(
                module: .appShield,
                threatClass: .emulatorDetected
            )

            let event = makeThreatEvent(
                threatClass: .emulatorDetected,
                severity: severity,
                actionTaken: decision.action
            )

            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }
    }

    /// Runs repackaging detection and reports results.
    private func checkRepackaging() async {
        let result = repackagingDetector.detect(
            pinnedTeamId: appShieldConfig.pinnedTeamId,
            expectedBundleId: appShieldConfig.expectedBundleId
        )

        if result.isDetected {
            let signalNames = result.triggeredSignals.map(\.rawValue).joined(separator: ", ")
            PMSSLogger.shared.warning(
                "Repackaging detected: \(signalNames)",
                module: Self.logModule
            )

            let decision = await PolicyEngine.shared.evaluate(
                module: .appShield,
                threatClass: .appSignatureMismatch
            )

            let event = makeThreatEvent(
                threatClass: .appSignatureMismatch,
                severity: .critical,
                actionTaken: decision.action
            )

            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }
    }

    /// Runs binary tamper detection and reports results.
    private func checkTamper() async {
        let result = tamperDetector.detect()

        if result.isDetected {
            let signalNames = result.triggeredSignals.map(\.rawValue).joined(separator: ", ")
            PMSSLogger.shared.warning(
                "Binary tampering detected: \(signalNames)",
                module: Self.logModule
            )

            let decision = await PolicyEngine.shared.evaluate(
                module: .appShield,
                threatClass: .binaryTampered
            )

            let event = makeThreatEvent(
                threatClass: .binaryTampered,
                severity: .critical,
                actionTaken: decision.action
            )

            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }
    }

    /// Runs fishhook symbol rebinding detection and reports results.
    private func checkFishHook() async {
        let result = fishHookDetector.detect()

        if result.isDetected {
            let signalNames = result.triggeredSignals.map(\.rawValue).joined(separator: ", ")
            PMSSLogger.shared.warning(
                "Symbol hook detected: \(signalNames)",
                module: Self.logModule
            )

            // Attempt remediation — restore original symbols
            fishHookDetector.denyAllFishHooks()

            let decision = await PolicyEngine.shared.evaluate(
                module: .appShield,
                threatClass: .symbolHookDetected
            )

            let event = makeThreatEvent(
                threatClass: .symbolHookDetected,
                severity: .critical,
                actionTaken: decision.action
            )

            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }
    }

    /// Runs MSHookFunction/Substrate detection and reports results.
    private func checkMSHook() async {
        let result = msHookDetector.detect()

        if result.isDetected {
            let signalNames = result.triggeredSignals.map(\.rawValue).joined(separator: ", ")
            PMSSLogger.shared.warning(
                "MSHookFunction detected: \(signalNames)",
                module: Self.logModule
            )

            let decision = await PolicyEngine.shared.evaluate(
                module: .appShield,
                threatClass: .msHookDetected
            )

            let event = makeThreatEvent(
                threatClass: .msHookDetected,
                severity: .critical,
                actionTaken: decision.action
            )

            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }
    }

    // MARK: - Periodic Scanning

    /// Starts the periodic scanning background task.
    private func startPeriodicScanning() {
        stopPeriodicScanning()

        let interval = appShieldConfig.scanInterval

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
