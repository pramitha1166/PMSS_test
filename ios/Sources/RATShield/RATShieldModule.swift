// PMSS - PayMedia Mobile Security Suite
// RATShieldModule.swift - Remote Access Trojan detection module
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core

/// The RATShield module detects remote access trojans, C2 traffic, process injection,
/// remote desktop sessions, and anomalous network patterns on iOS.
///
/// RATShield coordinates four independent detection subsystems:
/// - ``C2TrafficMonitor``: Detects command-and-control communication patterns.
/// - ``ProcessInjectionMonitor``: Detects dylib injection and hooking frameworks.
/// - ``RemoteDesktopDetector``: Detects screen sharing and remote access applications.
/// - ``NetworkAnomalyDetector``: Detects heartbeat patterns, Tor connections, and VPN abuse.
///
/// Each subsystem runs independently at its own scan interval. When a threat is
/// detected, a ``ThreatEvent`` is created and reported through the PMSS core
/// pipeline via ``PMSS/reportThreat(_:)``.
///
/// ## Usage
///
/// ```swift
/// let ratShield = RATShieldModule.shared
/// PMSS.shared.registerModule(ratShield)
/// ```
///
/// ## Configuration
///
/// RATShield uses ``RATShieldConfig`` for fine-grained control over which
/// detectors are enabled and their scanning intervals. Configuration is
/// set during ``initialize(config:)`` and can be updated at runtime.
///
/// ## Thread Safety
///
/// `RATShieldModule` uses `@unchecked Sendable` with an `NSLock` for state
/// protection. All detection subsystems are actors and are inherently thread-safe.
public final class RATShieldModule: PMSSModule, @unchecked Sendable {

    // MARK: - Singleton

    /// Shared instance of the RATShield module.
    public static let shared = RATShieldModule()

    // MARK: - PMSSModule

    /// The module type identifier.
    public let moduleType: PMSSModuleType = .ratShield

    /// Whether the module is actively monitoring for threats.
    public var isRunning: Bool {
        lock.withLock { _isRunning }
    }

    // MARK: - Properties

    /// Internal lock for thread-safe state management.
    private let lock = NSLock()

    /// Running state.
    private var _isRunning: Bool = false

    /// The active SDK configuration.
    private var sdkConfig: PMSSConfig?

    /// Module-specific configuration.
    private var ratConfig: RATShieldConfig = .default

    /// The shared RAT signature database.
    private let signatureDb = RATSignatureDatabase.shared

    /// C2 traffic detection subsystem.
    private var c2Monitor: C2TrafficMonitor?

    /// Process injection detection subsystem.
    private var processInjectionMonitor: ProcessInjectionMonitor?

    /// Remote desktop detection subsystem.
    private var remoteDesktopDetector: RemoteDesktopDetector?

    /// Network anomaly detection subsystem.
    private var networkAnomalyDetector: NetworkAnomalyDetector?

    /// Periodic scan tasks.
    private var c2ScanTask: Task<Void, Never>?
    private var injectionScanTask: Task<Void, Never>?
    private var remoteDesktopScanTask: Task<Void, Never>?
    private var anomalyScanTask: Task<Void, Never>?

    /// Initial scan task.
    private var initialScanTask: Task<Void, Never>?

    // MARK: - Initialization

    private init() {}

    // MARK: - PMSSModule Lifecycle

    /// Initializes the RATShield module with the SDK configuration.
    ///
    /// Creates all detection subsystems and prepares them for scanning.
    /// Does not start active monitoring; call ``start()`` for that.
    ///
    /// - Parameter config: The SDK configuration.
    public func initialize(config: PMSSConfig) {
        lock.withLock {
            sdkConfig = config
        }

        // Create detection subsystems
        let c2 = C2TrafficMonitor(signatureDb: signatureDb)
        let injection = ProcessInjectionMonitor(signatureDb: signatureDb)
        let desktop = RemoteDesktopDetector(signatureDb: signatureDb)
        let anomaly = NetworkAnomalyDetector(signatureDb: signatureDb)

        lock.withLock {
            c2Monitor = c2
            processInjectionMonitor = injection
            remoteDesktopDetector = desktop
            networkAnomalyDetector = anomaly
        }

        PMSSLogger.shared.info("RATShieldModule initialized", module: "RATShield")
    }

    /// Starts active threat monitoring.
    ///
    /// Starts all enabled detection subsystems, performs an immediate initial
    /// scan, and begins periodic scanning at configured intervals.
    public func start() {
        guard !isRunning else {
            PMSSLogger.shared.debug("RATShieldModule already running", module: "RATShield")
            return
        }

        lock.withLock {
            _isRunning = true
        }

        // Start all subsystems
        let c2 = lock.withLock { c2Monitor }
        let injection = lock.withLock { processInjectionMonitor }
        let desktop = lock.withLock { remoteDesktopDetector }
        let anomaly = lock.withLock { networkAnomalyDetector }
        let config = lock.withLock { ratConfig }

        // Start subsystems asynchronously
        Task {
            if config.enableC2Monitoring, let c2 = c2 {
                await c2.start()
            }
            if config.enableProcessInjectionDetection, let injection = injection {
                await injection.start()
            }
            if config.enableRemoteDesktopDetection, let desktop = desktop {
                await desktop.start()
            }
            if config.enableNetworkAnomalyDetection, let anomaly = anomaly {
                await anomaly.start()
            }
        }

        // Perform initial scan
        initialScanTask = Task { [weak self] in
            guard let self = self else { return }
            await self.performFullScan()
        }

        // Start periodic scans
        startPeriodicScans()

        PMSSLogger.shared.info("RATShieldModule started", module: "RATShield")
    }

    /// Stops active threat monitoring.
    ///
    /// Cancels all periodic scans and stops all detection subsystems.
    public func stop() {
        lock.withLock {
            _isRunning = false
        }

        // Cancel all scan tasks
        c2ScanTask?.cancel()
        injectionScanTask?.cancel()
        remoteDesktopScanTask?.cancel()
        anomalyScanTask?.cancel()
        initialScanTask?.cancel()

        c2ScanTask = nil
        injectionScanTask = nil
        remoteDesktopScanTask = nil
        anomalyScanTask = nil
        initialScanTask = nil

        // Stop all subsystems
        let c2 = lock.withLock { c2Monitor }
        let injection = lock.withLock { processInjectionMonitor }
        let desktop = lock.withLock { remoteDesktopDetector }
        let anomaly = lock.withLock { networkAnomalyDetector }

        Task {
            await c2?.stop()
            await injection?.stop()
            await desktop?.stop()
            await anomaly?.stop()
        }

        PMSSLogger.shared.info("RATShieldModule stopped", module: "RATShield")
    }

    // MARK: - Lifecycle Callbacks

    /// Called when the application transitions to the foreground.
    ///
    /// Triggers an immediate scan since the device state may have changed
    /// while the app was in the background.
    public func onAppDidBecomeActive() {
        guard isRunning else { return }

        PMSSLogger.shared.debug("RATShield: app became active, triggering scan", module: "RATShield")

        Task { [weak self] in
            await self?.performFullScan()
        }
    }

    /// Called when the application is about to enter the background.
    public func onAppWillResignActive() {
        // No special handling needed; periodic scans continue
        // if background execution is permitted
        PMSSLogger.shared.debug("RATShield: app will resign active", module: "RATShield")
    }

    /// Called when the application is about to terminate.
    public func onAppWillTerminate() {
        stop()
    }

    // MARK: - Configuration

    /// Updates the RATShield configuration at runtime.
    ///
    /// Changes take effect on the next scan cycle. If a detector is being
    /// disabled, its periodic scan is cancelled immediately.
    ///
    /// - Parameter config: The new configuration.
    public func updateConfig(_ config: RATShieldConfig) {
        let oldConfig = lock.withLock { ratConfig }

        lock.withLock {
            ratConfig = config
        }

        // Restart periodic scans if intervals changed or detectors toggled
        if oldConfig != config {
            stopPeriodicScans()

            if isRunning {
                startPeriodicScans()
            }

            PMSSLogger.shared.info(
                "RATShield config updated (C2: \(config.enableC2Monitoring), "
                + "injection: \(config.enableProcessInjectionDetection), "
                + "remote: \(config.enableRemoteDesktopDetection), "
                + "anomaly: \(config.enableNetworkAnomalyDetection))",
                module: "RATShield"
            )
        }
    }

    /// Returns the current RATShield configuration.
    public func currentConfig() -> RATShieldConfig {
        lock.withLock { ratConfig }
    }

    // MARK: - Scanning

    /// Performs a full scan across all enabled detectors.
    ///
    /// Results are evaluated against the policy engine and reported
    /// as threat events if they exceed the configured thresholds.
    private func performFullScan() async {
        guard isRunning else { return }

        let config = lock.withLock { ratConfig }
        let c2 = lock.withLock { c2Monitor }
        let injection = lock.withLock { processInjectionMonitor }
        let desktop = lock.withLock { remoteDesktopDetector }
        let anomaly = lock.withLock { networkAnomalyDetector }

        PMSSLogger.shared.debug("RATShield: starting full scan", module: "RATShield")

        // Run C2 scan
        if config.enableC2Monitoring, let c2 = c2 {
            let result = await c2.scan()
            if result.isCompromised {
                await handleC2Result(result)
            }
        }

        // Run process injection scan
        if config.enableProcessInjectionDetection, let injection = injection {
            let result = await injection.scan()
            if result.isCompromised {
                await handleInjectionResult(result)
            }
        }

        // Run remote desktop scan
        if config.enableRemoteDesktopDetection, let desktop = desktop {
            let result = await desktop.scan()
            if result.isRemoteAccessActive {
                await handleRemoteDesktopResult(result)
            }
        }

        // Run network anomaly scan
        if config.enableNetworkAnomalyDetection, let anomaly = anomaly {
            let result = await anomaly.scan()
            if result.hasAnomalies {
                await handleAnomalyResult(result)
            }
        }

        PMSSLogger.shared.debug("RATShield: full scan complete", module: "RATShield")
    }

    // MARK: - Result Handling

    /// Handles a C2 traffic detection result by creating and reporting threat events.
    private func handleC2Result(_ result: C2TrafficMonitor.C2DetectionResult) async {
        for threatClass in result.threatClasses {
            let decision = await PolicyEngine.shared.evaluate(
                module: .ratShield,
                threatClass: threatClass
            )

            let event = PMSS.shared.createThreatEvent(
                module: .ratShield,
                threatClass: threatClass,
                severity: result.maxSeverity,
                actionTaken: decision.action,
                offenderPkg: result.suspiciousConnections.first?.ratFamily
            )

            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }

        PMSSLogger.shared.warning(
            "C2 traffic detected: \(result.suspiciousConnections.count) suspicious connections",
            module: "RATShield"
        )
    }

    /// Handles a process injection detection result.
    private func handleInjectionResult(_ result: ProcessInjectionMonitor.ProcessInjectionResult) async {
        for threatClass in result.threatClasses {
            let decision = await PolicyEngine.shared.evaluate(
                module: .ratShield,
                threatClass: threatClass
            )

            let offender = result.artifacts.first?.ratFamily

            let event = PMSS.shared.createThreatEvent(
                module: .ratShield,
                threatClass: threatClass,
                severity: result.maxSeverity,
                actionTaken: decision.action,
                offenderPkg: offender
            )

            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }

        PMSSLogger.shared.warning(
            "Process injection detected: \(result.artifacts.count) artifacts found",
            module: "RATShield"
        )
    }

    /// Handles a remote desktop detection result.
    private func handleRemoteDesktopResult(
        _ result: RemoteDesktopDetector.RemoteDesktopDetectionResult
    ) async {
        for threatClass in result.threatClasses {
            let decision = await PolicyEngine.shared.evaluate(
                module: .ratShield,
                threatClass: threatClass
            )

            let offender = result.indicators.first?.applicationName

            let event = PMSS.shared.createThreatEvent(
                module: .ratShield,
                threatClass: threatClass,
                severity: result.maxSeverity,
                actionTaken: decision.action,
                offenderPkg: offender
            )

            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }

        PMSSLogger.shared.warning(
            "Remote desktop activity detected: \(result.indicators.count) indicators found",
            module: "RATShield"
        )
    }

    /// Handles a network anomaly detection result.
    private func handleAnomalyResult(_ result: NetworkAnomalyDetector.NetworkAnomalyResult) async {
        for threatClass in result.threatClasses {
            let decision = await PolicyEngine.shared.evaluate(
                module: .ratShield,
                threatClass: threatClass
            )

            let event = PMSS.shared.createThreatEvent(
                module: .ratShield,
                threatClass: threatClass,
                severity: result.maxSeverity,
                actionTaken: decision.action
            )

            await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
        }

        PMSSLogger.shared.warning(
            "Network anomalies detected: \(result.anomalies.count) anomalies found",
            module: "RATShield"
        )
    }

    // MARK: - Periodic Scanning

    /// Starts periodic scan tasks for all enabled detectors.
    private func startPeriodicScans() {
        let config = lock.withLock { ratConfig }

        if config.enableC2Monitoring {
            c2ScanTask = createPeriodicTask(
                interval: config.c2ScanInterval,
                label: "C2"
            ) { [weak self] in
                guard let self = self else { return }
                let c2 = self.lock.withLock { self.c2Monitor }
                if let c2 = c2 {
                    let result = await c2.scan()
                    if result.isCompromised {
                        await self.handleC2Result(result)
                    }
                }
            }
        }

        if config.enableProcessInjectionDetection {
            injectionScanTask = createPeriodicTask(
                interval: config.processInjectionScanInterval,
                label: "Injection"
            ) { [weak self] in
                guard let self = self else { return }
                let injection = self.lock.withLock { self.processInjectionMonitor }
                if let injection = injection {
                    let result = await injection.scan()
                    if result.isCompromised {
                        await self.handleInjectionResult(result)
                    }
                }
            }
        }

        if config.enableRemoteDesktopDetection {
            remoteDesktopScanTask = createPeriodicTask(
                interval: config.remoteDesktopScanInterval,
                label: "RemoteDesktop"
            ) { [weak self] in
                guard let self = self else { return }
                let desktop = self.lock.withLock { self.remoteDesktopDetector }
                if let desktop = desktop {
                    let result = await desktop.scan()
                    if result.isRemoteAccessActive {
                        await self.handleRemoteDesktopResult(result)
                    }
                }
            }
        }

        if config.enableNetworkAnomalyDetection {
            anomalyScanTask = createPeriodicTask(
                interval: config.networkAnomalyScanInterval,
                label: "Anomaly"
            ) { [weak self] in
                guard let self = self else { return }
                let anomaly = self.lock.withLock { self.networkAnomalyDetector }
                if let anomaly = anomaly {
                    let result = await anomaly.scan()
                    if result.hasAnomalies {
                        await self.handleAnomalyResult(result)
                    }
                }
            }
        }
    }

    /// Stops all periodic scan tasks.
    private func stopPeriodicScans() {
        c2ScanTask?.cancel()
        injectionScanTask?.cancel()
        remoteDesktopScanTask?.cancel()
        anomalyScanTask?.cancel()

        c2ScanTask = nil
        injectionScanTask = nil
        remoteDesktopScanTask = nil
        anomalyScanTask = nil
    }

    /// Creates a periodic task that runs the given work at the specified interval.
    private func createPeriodicTask(
        interval: TimeInterval,
        label: String,
        work: @escaping @Sendable () async -> Void
    ) -> Task<Void, Never> {
        Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000))

                guard !Task.isCancelled else { break }
                guard let self = self, self.isRunning else { break }

                PMSSLogger.shared.debug(
                    "RATShield: periodic \(label) scan",
                    module: "RATShield"
                )

                await work()
            }
        }
    }
}
