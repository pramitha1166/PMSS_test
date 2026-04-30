// PMSS - PayMedia Mobile Security Suite
// AccessibilityDetector.swift - Assistive technology monitoring
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core
#if canImport(UIKit)
import UIKit
#endif

/// Result of an accessibility service detection check.
///
/// Contains the state of all monitored assistive technologies and
/// a risk assessment based on the combination of active services
/// and device integrity.
public struct AccessibilityDetectionResult: Sendable {
    /// Whether VoiceOver is currently running.
    public let isVoiceOverRunning: Bool

    /// Whether Switch Control is currently running.
    public let isSwitchControlRunning: Bool

    /// Whether AssistiveTouch is currently enabled.
    public let isAssistiveTouchRunning: Bool

    /// Whether the device is jailbroken (cross-referenced with IntegrityChecker).
    public let isDeviceJailbroken: Bool

    /// Whether an accessibility abuse risk has been identified.
    ///
    /// This is `true` when assistive technology is running on a jailbroken
    /// device, which may indicate accessibility services being abused for
    /// remote control or screen reading.
    public let isAccessibilityAbuseRisk: Bool

    /// Human-readable description of the detected state.
    public let description: String

    /// Creates a safe result with no assistive technologies active.
    public static let safe = AccessibilityDetectionResult(
        isVoiceOverRunning: false,
        isSwitchControlRunning: false,
        isAssistiveTouchRunning: false,
        isDeviceJailbroken: false,
        isAccessibilityAbuseRisk: false,
        description: "No accessibility services detected"
    )
}

/// Monitors assistive technology usage and detects potential accessibility abuse.
///
/// `AccessibilityDetector` monitors the state of iOS accessibility features:
/// - VoiceOver
/// - Switch Control
/// - AssistiveTouch
///
/// On jailbroken devices, assistive technology services can be exploited by
/// malware to read screen content or inject touch events. This detector
/// cross-references the accessibility state with the device integrity
/// status from ``IntegrityChecker`` to identify abuse risks.
///
/// ## Usage
///
/// ```swift
/// let detector = AccessibilityDetector()
/// detector.onAccessibilityAbuseDetected = { result in
///     // Accessibility abuse risk on jailbroken device
/// }
/// detector.startMonitoring()
/// ```
public final class AccessibilityDetector: @unchecked Sendable {

    // MARK: - Properties

    /// Callback invoked when accessibility abuse is detected.
    ///
    /// Called when assistive technology is running on a jailbroken device.
    public var onAccessibilityAbuseDetected: (@Sendable (AccessibilityDetectionResult) -> Void)?

    /// Callback invoked when any accessibility state changes.
    public var onAccessibilityStateChanged: (@Sendable (AccessibilityDetectionResult) -> Void)?

    /// Whether the detector is actively monitoring.
    public private(set) var isMonitoring: Bool = false

    /// The most recent detection result.
    public private(set) var lastResult: AccessibilityDetectionResult = .safe

    /// Cached jailbreak state from IntegrityChecker.
    private var cachedJailbreakState: Bool = false

    private let lock = NSLock()
    private let logger = PMSSLogger.shared
    private static let moduleName = "AccessibilityDetector"

    // MARK: - Initialization

    /// Creates a new accessibility detector.
    public init() {}

    deinit {
        stopMonitoring()
    }

    // MARK: - Monitoring

    /// Starts monitoring for accessibility state changes.
    ///
    /// Registers for VoiceOver, Switch Control, and AssistiveTouch
    /// notifications, and performs an initial check including jailbreak
    /// cross-referencing.
    public func startMonitoring() {
        lock.lock()
        guard !isMonitoring else {
            lock.unlock()
            return
        }
        isMonitoring = true
        lock.unlock()

        registerNotifications()

        logger.info("Accessibility monitoring started", module: Self.moduleName)

        // Check jailbreak state and perform initial check
        Task {
            await refreshJailbreakState()
            performCheck()
        }
    }

    /// Stops monitoring for accessibility state changes.
    ///
    /// Removes all notification observers. Safe to call multiple times.
    public func stopMonitoring() {
        lock.lock()
        guard isMonitoring else {
            lock.unlock()
            return
        }
        isMonitoring = false
        lock.unlock()

        unregisterNotifications()

        logger.info("Accessibility monitoring stopped", module: Self.moduleName)
    }

    /// Performs an immediate check of all accessibility services.
    ///
    /// - Returns: The current ``AccessibilityDetectionResult``.
    @discardableResult
    public func performCheck() -> AccessibilityDetectionResult {
        let result = evaluateAccessibilityState()

        lock.lock()
        let previousResult = lastResult
        lastResult = result
        lock.unlock()

        // Notify on state change
        if result.isVoiceOverRunning != previousResult.isVoiceOverRunning ||
            result.isSwitchControlRunning != previousResult.isSwitchControlRunning ||
            result.isAssistiveTouchRunning != previousResult.isAssistiveTouchRunning {
            onAccessibilityStateChanged?(result)
        }

        // Notify on abuse detection
        if result.isAccessibilityAbuseRisk && !previousResult.isAccessibilityAbuseRisk {
            logger.warning(
                "Accessibility abuse risk detected: \(result.description)",
                module: Self.moduleName
            )
            onAccessibilityAbuseDetected?(result)
        }

        return result
    }

    // MARK: - Internal (visible for testing)

    /// Evaluates accessibility state with injectable parameters for testing.
    ///
    /// - Parameters:
    ///   - voiceOverRunning: Whether VoiceOver is running.
    ///   - switchControlRunning: Whether Switch Control is running.
    ///   - assistiveTouchRunning: Whether AssistiveTouch is running.
    ///   - jailbroken: Whether the device is jailbroken.
    /// - Returns: The detection result.
    internal func evaluateAccessibilityState(
        voiceOverRunning: Bool? = nil,
        switchControlRunning: Bool? = nil,
        assistiveTouchRunning: Bool? = nil,
        jailbroken: Bool? = nil
    ) -> AccessibilityDetectionResult {
        #if canImport(UIKit) && !os(watchOS)
        let voiceOver = voiceOverRunning ?? UIAccessibility.isVoiceOverRunning
        let switchControl = switchControlRunning ?? UIAccessibility.isSwitchControlRunning
        let assistiveTouch = assistiveTouchRunning ?? UIAccessibility.isAssistiveTouchRunning
        #else
        let voiceOver = voiceOverRunning ?? false
        let switchControl = switchControlRunning ?? false
        let assistiveTouch = assistiveTouchRunning ?? false
        #endif

        lock.lock()
        let isJailbroken = jailbroken ?? cachedJailbreakState
        lock.unlock()

        let anyServiceActive = voiceOver || switchControl || assistiveTouch
        let isAbuseRisk = anyServiceActive && isJailbroken

        var descriptions: [String] = []
        if voiceOver { descriptions.append("VoiceOver active") }
        if switchControl { descriptions.append("Switch Control active") }
        if assistiveTouch { descriptions.append("AssistiveTouch active") }
        if isJailbroken { descriptions.append("device is jailbroken") }
        if isAbuseRisk { descriptions.append("ABUSE RISK") }

        let description = descriptions.isEmpty
            ? "No accessibility services detected"
            : descriptions.joined(separator: "; ")

        return AccessibilityDetectionResult(
            isVoiceOverRunning: voiceOver,
            isSwitchControlRunning: switchControl,
            isAssistiveTouchRunning: assistiveTouch,
            isDeviceJailbroken: isJailbroken,
            isAccessibilityAbuseRisk: isAbuseRisk,
            description: description
        )
    }

    /// Refreshes the cached jailbreak state from IntegrityChecker.
    internal func refreshJailbreakState() async {
        let integrityResult = await IntegrityChecker.shared.checkForJailbreak()
        lock.lock()
        cachedJailbreakState = !integrityResult.passed
        lock.unlock()

        logger.debug(
            "Jailbreak state refreshed: \(!integrityResult.passed)",
            module: Self.moduleName
        )
    }

    /// Sets the cached jailbreak state directly (for testing).
    internal func setJailbreakState(_ jailbroken: Bool) {
        lock.lock()
        cachedJailbreakState = jailbroken
        lock.unlock()
    }

    // MARK: - Private

    private func registerNotifications() {
        #if canImport(UIKit) && !os(watchOS)
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleVoiceOverChanged),
            name: UIAccessibility.voiceOverStatusDidChangeNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleSwitchControlChanged),
            name: UIAccessibility.switchControlStatusDidChangeNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleAssistiveTouchChanged),
            name: UIAccessibility.assistiveTouchStatusDidChangeNotification,
            object: nil
        )
        #endif
    }

    private func unregisterNotifications() {
        #if canImport(UIKit) && !os(watchOS)
        NotificationCenter.default.removeObserver(
            self,
            name: UIAccessibility.voiceOverStatusDidChangeNotification,
            object: nil
        )
        NotificationCenter.default.removeObserver(
            self,
            name: UIAccessibility.switchControlStatusDidChangeNotification,
            object: nil
        )
        NotificationCenter.default.removeObserver(
            self,
            name: UIAccessibility.assistiveTouchStatusDidChangeNotification,
            object: nil
        )
        #endif
    }

    // MARK: - Notification Handlers

    @objc private func handleVoiceOverChanged(_ notification: Notification) {
        logger.debug("VoiceOver status changed", module: Self.moduleName)
        performCheck()
    }

    @objc private func handleSwitchControlChanged(_ notification: Notification) {
        logger.debug("Switch Control status changed", module: Self.moduleName)
        performCheck()
    }

    @objc private func handleAssistiveTouchChanged(_ notification: Notification) {
        logger.debug("AssistiveTouch status changed", module: Self.moduleName)
        performCheck()
    }
}
