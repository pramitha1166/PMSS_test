// PMSS - PayMedia Mobile Security Suite
// OverlayShieldModule.swift - Overlay and screen protection module
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core
#if canImport(UIKit)
import UIKit
#endif

/// The OverlayShield module for the PMSS security suite.
///
/// `OverlayShieldModule` detects and protects against screen-level threats:
/// - **Screen capture/recording**: Monitors for active screen recording,
///   AirPlay mirroring, and ReplayKit sessions.
/// - **Screenshots**: Detects screenshot events and tracks frequency
///   for anomaly detection.
/// - **Third-party keyboards**: Monitors for untrusted keyboard extensions
///   that may act as keyloggers.
/// - **Accessibility abuse**: Detects potential misuse of assistive
///   technologies on jailbroken devices.
/// - **Secure UI**: Provides screenshot prevention and background blur
///   protection via ``SecureWindowManager``.
///
/// ## Initialization
///
/// The module is typically registered with the PMSS SDK automatically.
/// For standalone use:
///
/// ```swift
/// let overlayShield = OverlayShieldModule.shared
/// overlayShield.configure(OverlayShieldConfig(
///     enableScreenCaptureDetection: true,
///     enableBackgroundBlur: true
/// ))
/// overlayShield.initialize(config: pmssConfig)
/// overlayShield.start()
/// ```
///
/// ## Threat Events
///
/// The module emits ``ThreatEvent`` instances for the following threat classes:
/// - `.screenRecording` - Screen capture or recording detected
/// - `.customKeyboard` - Untrusted third-party keyboard detected
/// - `.accessibilityAbuse` - Accessibility abuse risk on jailbroken device
/// - `.overlayDetected` - Screenshot anomaly (high frequency)
public final class OverlayShieldModule: @unchecked Sendable, PMSSModule {

    // MARK: - Singleton

    /// Shared OverlayShield module instance.
    public static let shared = OverlayShieldModule()

    // MARK: - PMSSModule Properties

    /// The module type identifier.
    public let moduleType: PMSSModuleType = .overlayShield

    /// Whether the module is actively monitoring for threats.
    public var isRunning: Bool {
        lock.withLock { _isRunning }
    }

    // MARK: - Module-Specific Properties

    /// The current module configuration.
    public var overlayConfig: OverlayShieldConfig {
        lock.withLock { _overlayConfig }
    }

    /// The screen capture detector.
    public let screenCaptureDetector = ScreenCaptureDetector()

    /// The screenshot detector.
    public private(set) var screenshotDetector: ScreenshotDetector

    /// The keyboard detector.
    public let keyboardDetector = KeyboardDetector()

    /// The accessibility detector.
    public let accessibilityDetector = AccessibilityDetector()

    /// The secure window manager for screenshot prevention and background blur.
    public let secureWindowManager = SecureWindowManager()

    // MARK: - Private Properties

    private let lock = NSLock()
    private var _isRunning = false
    private var _overlayConfig = OverlayShieldConfig.default
    private var _pmssConfig: PMSSConfig?

    private let logger = PMSSLogger.shared
    private static let moduleName = "OverlayShield"

    // MARK: - Initialization

    private init() {
        screenshotDetector = ScreenshotDetector(anomalyThreshold: _overlayConfig.screenshotAnomalyThreshold)
    }

    // MARK: - Configuration

    /// Configures the OverlayShield module with custom settings.
    ///
    /// Must be called before ``start()`` for settings to take effect.
    /// Calling while running will update settings and restart detectors.
    ///
    /// - Parameter config: The module-specific configuration.
    public func configure(_ config: OverlayShieldConfig) {
        lock.lock()
        let wasRunning = _isRunning
        _overlayConfig = config
        lock.unlock()

        // Recreate screenshot detector with updated threshold
        screenshotDetector = ScreenshotDetector(anomalyThreshold: config.screenshotAnomalyThreshold)

        // Update keyboard detector trusted list
        keyboardDetector.updateTrustedKeyboards(config.trustedKeyboardBundleIds)

        // Update secure window manager
        #if canImport(UIKit)
        secureWindowManager.blurStyle = config.blurStyle
        #endif
        secureWindowManager.enableBackgroundBlur = config.enableBackgroundBlur

        logger.info("OverlayShield configuration updated", module: Self.moduleName)

        // If running, restart with new config
        if wasRunning {
            stop()
            start()
        }
    }

    // MARK: - PMSSModule Lifecycle

    /// Initializes the module with the SDK configuration.
    ///
    /// Stores the configuration and prepares detectors. Does not start
    /// active monitoring -- call ``start()`` for that.
    ///
    /// - Parameter config: The SDK configuration.
    public func initialize(config: PMSSConfig) {
        lock.lock()
        _pmssConfig = config
        lock.unlock()

        logger.info("OverlayShield module initialized", module: Self.moduleName)
    }

    /// Starts active threat monitoring.
    ///
    /// Starts all enabled detectors and the secure window manager,
    /// then registers callbacks for threat event generation.
    public func start() {
        lock.lock()
        guard !_isRunning else {
            lock.unlock()
            logger.debug("OverlayShield already running", module: Self.moduleName)
            return
        }
        _isRunning = true
        let config = _overlayConfig
        lock.unlock()

        // Wire up detector callbacks before starting them
        configureDetectorCallbacks()

        // Start detectors based on config
        if config.enableScreenCaptureDetection {
            screenCaptureDetector.startMonitoring()
        }

        if config.enableScreenshotLogging {
            screenshotDetector.startMonitoring()
        }

        if config.enableKeyboardDetection {
            keyboardDetector.startMonitoring()
        }

        if config.enableAccessibilityDetection {
            accessibilityDetector.startMonitoring()
        }

        // Start secure window manager
        if config.enableBackgroundBlur {
            secureWindowManager.activate()
        }

        logger.info("OverlayShield module started", module: Self.moduleName)
    }

    /// Stops active threat monitoring.
    ///
    /// Stops all detectors and the secure window manager, and clears callbacks.
    public func stop() {
        lock.lock()
        guard _isRunning else {
            lock.unlock()
            return
        }
        _isRunning = false
        lock.unlock()

        screenCaptureDetector.stopMonitoring()
        screenshotDetector.stopMonitoring()
        keyboardDetector.stopMonitoring()
        accessibilityDetector.stopMonitoring()
        secureWindowManager.deactivate()

        // Clear callbacks
        screenCaptureDetector.onCaptureStateChanged = nil
        screenshotDetector.onScreenshotDetected = nil
        keyboardDetector.onUntrustedKeyboardDetected = nil
        accessibilityDetector.onAccessibilityAbuseDetected = nil

        logger.info("OverlayShield module stopped", module: Self.moduleName)
    }

    // MARK: - App Lifecycle

    /// Called when the app becomes active.
    ///
    /// Resumes monitoring and removes the background blur overlay.
    public func onAppDidBecomeActive() {
        logger.debug("App became active", module: Self.moduleName)

        // Screen capture state may have changed while in background
        if overlayConfig.enableScreenCaptureDetection {
            screenCaptureDetector.performCheck()
        }
    }

    /// Called when the app will resign active state.
    ///
    /// The secure window manager handles the blur overlay automatically.
    public func onAppWillResignActive() {
        logger.debug("App will resign active", module: Self.moduleName)
    }

    /// Called when the app will terminate.
    ///
    /// Performs cleanup.
    public func onAppWillTerminate() {
        logger.debug("App will terminate", module: Self.moduleName)
        stop()
    }

    // MARK: - Private

    /// Configures callbacks on all detectors to emit ThreatEvents.
    private func configureDetectorCallbacks() {
        // Screen capture callback
        screenCaptureDetector.onCaptureStateChanged = { [weak self] result in
            guard let self, result.isCaptured || result.isExternalDisplayConnected else { return }
            Task {
                await self.emitThreatEvent(
                    threatClass: .screenRecording,
                    severity: .high,
                    description: result.description
                )
            }
        }

        // Screenshot callback
        screenshotDetector.onScreenshotDetected = { [weak self] result in
            guard let self else { return }
            let severity: Severity = result.isAnomalous ? .high : .info
            let threatClass: ThreatClass = result.isAnomalous ? .overlayDetected : .screenRecording
            Task {
                await self.emitThreatEvent(
                    threatClass: threatClass,
                    severity: severity,
                    description: result.description
                )
            }
        }

        // Keyboard callback
        keyboardDetector.onUntrustedKeyboardDetected = { [weak self] result in
            guard let self else { return }
            Task {
                await self.emitThreatEvent(
                    threatClass: .customKeyboard,
                    severity: .medium,
                    offenderPkg: result.activeKeyboardIdentifier,
                    description: result.description
                )
            }
        }

        // Accessibility abuse callback
        accessibilityDetector.onAccessibilityAbuseDetected = { [weak self] result in
            guard let self else { return }
            Task {
                await self.emitThreatEvent(
                    threatClass: .accessibilityAbuse,
                    severity: .high,
                    description: result.description
                )
            }
        }
    }

    /// Creates and reports a ThreatEvent through the PMSS pipeline.
    private func emitThreatEvent(
        threatClass: ThreatClass,
        severity: Severity,
        offenderPkg: String? = nil,
        description: String
    ) async {
        let decision = await PolicyEngine.shared.evaluate(
            module: .overlayShield,
            threatClass: threatClass
        )

        let event = PMSS.shared.createThreatEvent(
            module: .overlayShield,
            threatClass: threatClass,
            severity: severity,
            actionTaken: decision.action,
            offenderPkg: offenderPkg
        )

        logger.warning(
            "Threat detected: \(threatClass.rawValue) [\(severity.rawValue)] - \(description)",
            module: Self.moduleName
        )

        await PMSS.shared.reportThreat(event, shouldReport: decision.shouldReport)
    }
}
