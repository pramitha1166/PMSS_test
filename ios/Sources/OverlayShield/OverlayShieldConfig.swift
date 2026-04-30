// PMSS - PayMedia Mobile Security Suite
// OverlayShieldConfig.swift - OverlayShield module configuration
// Copyright (c) 2025 PayMedia. All rights reserved.

#if canImport(UIKit)
import UIKit
#endif

/// Configuration for the OverlayShield module.
///
/// Controls which detection and protection features are active, along with
/// their specific parameters. Pass an instance via
/// ``OverlayShieldModule/configure(_:)`` or use the defaults.
///
/// ```swift
/// var config = OverlayShieldConfig()
/// config.enableScreenCaptureDetection = true
/// config.trustedKeyboardBundleIds = ["com.example.trusted-keyboard"]
/// overlayShield.configure(config)
/// ```
public struct OverlayShieldConfig: Sendable, Equatable {

    // MARK: - Detection Toggles

    /// Whether to monitor for screen capture and recording.
    ///
    /// When enabled, the module watches `UIScreen.capturedDidChangeNotification`
    /// and checks `UIScreen.main.isCaptured` to detect screen recording,
    /// AirPlay mirroring, and ReplayKit sessions.
    public var enableScreenCaptureDetection: Bool

    /// Whether to log screenshot events.
    ///
    /// When enabled, the module registers for
    /// `UIApplication.userDidTakeScreenshotNotification` and reports each
    /// screenshot as a threat event.
    public var enableScreenshotLogging: Bool

    /// Whether to detect third-party keyboards.
    ///
    /// When enabled, the module monitors `UITextInputMode` changes and
    /// alerts when an untrusted keyboard becomes active during sensitive input.
    public var enableKeyboardDetection: Bool

    /// Bundle identifiers of trusted third-party keyboards.
    ///
    /// Keyboards matching these identifiers are not flagged as threats.
    /// System keyboards are always considered trusted.
    public var trustedKeyboardBundleIds: Set<String>

    /// Whether to monitor accessibility services for potential abuse.
    ///
    /// When enabled, the module checks for VoiceOver, Switch Control,
    /// AssistiveTouch, and cross-references with jailbreak state.
    public var enableAccessibilityDetection: Bool

    // MARK: - Protection Toggles

    /// Whether to apply a blur overlay when the app enters the background.
    ///
    /// This prevents the app snapshot in the task switcher from revealing
    /// sensitive content.
    public var enableBackgroundBlur: Bool

    /// The blur effect style applied when the app enters the background.
    #if canImport(UIKit)
    public var blurStyle: UIBlurEffect.Style
    #endif

    /// Maximum number of screenshots per minute before triggering anomaly detection.
    ///
    /// When the screenshot frequency exceeds this threshold within a rolling
    /// 60-second window, the detector raises the severity to `.high`.
    public var screenshotAnomalyThreshold: Int

    // MARK: - Initialization

    /// Creates a new OverlayShield configuration with default values.
    ///
    /// Default values:
    /// - `enableScreenCaptureDetection`: `true`
    /// - `enableScreenshotLogging`: `true`
    /// - `enableKeyboardDetection`: `true`
    /// - `trustedKeyboardBundleIds`: empty
    /// - `enableAccessibilityDetection`: `true`
    /// - `enableBackgroundBlur`: `true`
    /// - `blurStyle`: `.regular`
    /// - `screenshotAnomalyThreshold`: `5`
    public init(
        enableScreenCaptureDetection: Bool = true,
        enableScreenshotLogging: Bool = true,
        enableKeyboardDetection: Bool = true,
        trustedKeyboardBundleIds: Set<String> = [],
        enableAccessibilityDetection: Bool = true,
        enableBackgroundBlur: Bool = true,
        screenshotAnomalyThreshold: Int = 5
    ) {
        self.enableScreenCaptureDetection = enableScreenCaptureDetection
        self.enableScreenshotLogging = enableScreenshotLogging
        self.enableKeyboardDetection = enableKeyboardDetection
        self.trustedKeyboardBundleIds = trustedKeyboardBundleIds
        self.enableAccessibilityDetection = enableAccessibilityDetection
        self.enableBackgroundBlur = enableBackgroundBlur
        self.screenshotAnomalyThreshold = screenshotAnomalyThreshold
        #if canImport(UIKit)
        self.blurStyle = .regular
        #endif
    }

    /// The default configuration with all features enabled.
    public static let `default` = OverlayShieldConfig()
}
