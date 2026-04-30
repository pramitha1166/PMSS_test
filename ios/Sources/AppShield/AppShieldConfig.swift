// PMSS - PayMedia Mobile Security Suite
// AppShieldConfig.swift - AppShield module configuration
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// Configuration for the AppShield module.
///
/// Controls which detection checks are enabled, the expected app identity
/// for repackaging detection, and periodic scanning behavior.
///
/// ```swift
/// let config = AppShieldConfig(
///     pinnedTeamId: "ABCDE12345",
///     expectedBundleId: "com.example.myapp",
///     enablePeriodicScanning: true,
///     scanInterval: 30
/// )
/// ```
public struct AppShieldConfig: Sendable {

    // MARK: - Identity Verification

    /// The expected Apple Team ID for code signing verification.
    ///
    /// Used by ``RepackagingDetector`` to confirm the app was signed by
    /// the legitimate developer. If `nil`, repackaging checks that depend
    /// on the team identifier are skipped.
    public let pinnedTeamId: String?

    /// The expected bundle identifier for the application.
    ///
    /// Used by ``RepackagingDetector`` to verify the app has not been
    /// repackaged with a different bundle identifier. If `nil`, the
    /// check uses the main bundle's identifier as the expected value.
    public let expectedBundleId: String?

    // MARK: - Scanning Behavior

    /// Whether periodic background scanning is enabled.
    ///
    /// When `true`, the module runs all detection checks at the interval
    /// specified by ``scanInterval``. Defaults to `true`.
    public let enablePeriodicScanning: Bool

    /// The interval in seconds between periodic detection scans.
    ///
    /// Only applicable when ``enablePeriodicScanning`` is `true`.
    /// Defaults to 30 seconds. Minimum value is 5 seconds.
    public let scanInterval: TimeInterval

    /// Whether to allow the app to run in the iOS Simulator during debug builds.
    ///
    /// When `true` and the build configuration is `DEBUG`, simulator
    /// detection produces a `.info` severity event instead of `.medium`.
    /// Defaults to `true`.
    public let simulatorAllowedInDebug: Bool

    // MARK: - Detection Toggles

    /// Whether Frida detection is enabled. Defaults to `true`.
    public let enableFridaDetection: Bool

    /// Whether Substrate/hooking framework detection is enabled. Defaults to `true`.
    public let enableSubstrateDetection: Bool

    /// Whether debugger detection is enabled. Defaults to `true`.
    public let enableDebuggerDetection: Bool

    /// Whether simulator detection is enabled. Defaults to `true`.
    public let enableSimulatorDetection: Bool

    /// Whether repackaging detection is enabled. Defaults to `true`.
    public let enableRepackagingDetection: Bool

    /// Whether binary tamper detection is enabled. Defaults to `true`.
    public let enableTamperDetection: Bool

    /// Whether fishhook symbol rebinding detection is enabled. Defaults to `true`.
    public let enableFishHookDetection: Bool

    /// Whether MSHookFunction/Substrate detection is enabled. Defaults to `true`.
    public let enableMSHookDetection: Bool

    // MARK: - Initialization

    /// Creates an AppShield configuration.
    ///
    /// - Parameters:
    ///   - pinnedTeamId: Expected Apple Team ID for signing verification.
    ///   - expectedBundleId: Expected bundle identifier.
    ///   - enablePeriodicScanning: Enable periodic background scans. Defaults to `true`.
    ///   - scanInterval: Interval between periodic scans in seconds. Defaults to 30.
    ///   - simulatorAllowedInDebug: Allow simulator in debug builds. Defaults to `true`.
    ///   - enableFridaDetection: Enable Frida detection. Defaults to `true`.
    ///   - enableSubstrateDetection: Enable Substrate detection. Defaults to `true`.
    ///   - enableDebuggerDetection: Enable debugger detection. Defaults to `true`.
    ///   - enableSimulatorDetection: Enable simulator detection. Defaults to `true`.
    ///   - enableRepackagingDetection: Enable repackaging detection. Defaults to `true`.
    ///   - enableTamperDetection: Enable tamper detection. Defaults to `true`.
    public init(
        pinnedTeamId: String? = nil,
        expectedBundleId: String? = nil,
        enablePeriodicScanning: Bool = true,
        scanInterval: TimeInterval = 30,
        simulatorAllowedInDebug: Bool = true,
        enableFridaDetection: Bool = true,
        enableSubstrateDetection: Bool = true,
        enableDebuggerDetection: Bool = true,
        enableSimulatorDetection: Bool = true,
        enableRepackagingDetection: Bool = true,
        enableTamperDetection: Bool = true,
        enableFishHookDetection: Bool = true,
        enableMSHookDetection: Bool = true
    ) {
        self.pinnedTeamId = pinnedTeamId
        self.expectedBundleId = expectedBundleId
        self.enablePeriodicScanning = enablePeriodicScanning
        self.scanInterval = max(5, scanInterval)
        self.simulatorAllowedInDebug = simulatorAllowedInDebug
        self.enableFridaDetection = enableFridaDetection
        self.enableSubstrateDetection = enableSubstrateDetection
        self.enableDebuggerDetection = enableDebuggerDetection
        self.enableSimulatorDetection = enableSimulatorDetection
        self.enableRepackagingDetection = enableRepackagingDetection
        self.enableTamperDetection = enableTamperDetection
        self.enableFishHookDetection = enableFishHookDetection
        self.enableMSHookDetection = enableMSHookDetection
    }

    /// Default configuration with all detections enabled and no pinned identity.
    public static let `default` = AppShieldConfig()
}
