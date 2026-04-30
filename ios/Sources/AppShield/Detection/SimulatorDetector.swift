// PMSS - PayMedia Mobile Security Suite
// SimulatorDetector.swift - iOS Simulator detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core

/// Result of a simulator detection scan.
///
/// Contains the overall detection verdict and the specific signals
/// that triggered the detection.
public struct SimulatorDetectionResult: Sendable {
    /// Whether a simulator environment was detected.
    public let isDetected: Bool

    /// The individual detection signals that were triggered.
    public let triggeredSignals: [Signal]

    /// Individual simulator detection signals.
    public enum Signal: String, Sendable, CaseIterable {
        /// SIMULATOR_DEVICE_NAME environment variable is present.
        case simulatorEnvVariable
        /// Runtime architecture is x86_64 or i386 (non-Apple Silicon Mac).
        case simulatorArchitecture
        /// Simulator-specific file paths exist.
        case simulatorPaths
        /// Compile-time TARGET_OS_SIMULATOR flag was set.
        case compileTimeFlag
        /// The device model string indicates a simulator.
        case simulatorDeviceModel
    }
}

/// Detects whether the application is running in the iOS Simulator.
///
/// The iOS Simulator is a development tool that emulates iOS on macOS.
/// While useful for development, an app running in the Simulator in
/// production may indicate reverse engineering or unauthorized testing.
///
/// Detection signals include:
///
/// 1. **Environment variables** - `SIMULATOR_DEVICE_NAME` and related vars.
/// 2. **Architecture check** - x86_64 architecture on non-Apple Silicon.
/// 3. **Simulator paths** - Paths unique to the Simulator environment.
/// 4. **Compile-time flag** - `TARGET_OS_SIMULATOR` preprocessor directive.
/// 5. **Device model** - Runtime model identification.
///
/// ## Debug Builds
///
/// In debug builds, simulator detection can optionally produce lower-severity
/// events via the ``AppShieldConfig/simulatorAllowedInDebug`` setting.
///
/// ## Thread Safety
///
/// `SimulatorDetector` is a `Sendable` struct with no mutable state.
public struct SimulatorDetector: Sendable {

    /// Shared detector instance.
    public static let shared = SimulatorDetector()

    // MARK: - Known Environment Variables

    /// Environment variables set by the iOS Simulator runtime.
    private static let simulatorEnvVars: [String] = [
        "SIMULATOR_DEVICE_NAME",
        "SIMULATOR_HOST_HOME",
        "SIMULATOR_RUNTIME_VERSION",
        "SIMULATOR_MAINSCREEN_HEIGHT",
        "SIMULATOR_MAINSCREEN_WIDTH",
        "SIMULATOR_MAINSCREEN_SCALE"
    ]

    /// Paths that exist only in the Simulator environment.
    private static let simulatorPaths: [String] = [
        "/Applications/Xcode.app",
        "/Library/Developer/CoreSimulator",
        "/AppleInternal"
    ]

    // MARK: - Public API

    /// Runs all simulator detection checks and returns a combined result.
    ///
    /// Each check is independent and runs regardless of prior results.
    ///
    /// - Returns: A ``SimulatorDetectionResult`` with the overall verdict and triggered signals.
    public func detect() -> SimulatorDetectionResult {
        var signals: [SimulatorDetectionResult.Signal] = []

        if checkSimulatorEnvironment() {
            signals.append(.simulatorEnvVariable)
        }

        if checkSimulatorArchitecture() {
            signals.append(.simulatorArchitecture)
        }

        if checkSimulatorPaths() {
            signals.append(.simulatorPaths)
        }

        if checkCompileTimeFlag() {
            signals.append(.compileTimeFlag)
        }

        if checkDeviceModel() {
            signals.append(.simulatorDeviceModel)
        }

        // F7: HMAC-keyed native cross-check. Simulator checks are very
        // easy to spoof at the Swift level (string-based env-var and
        // path checks); native corroboration closes the hooking gap.
        let swiftDetected = !signals.isEmpty
        let verdict = NativeCrossCheck.crossCheckSimulator(swiftResult: swiftDetected)
        let finalDetected: Bool
        if !verdict.hmacValid {
            PMSSLogger.shared.error(
                "F7 Simulator cross-check HMAC invalid — trusting native (native=\(verdict.nativeResult))",
                module: "AppShield"
            )
            AppShieldCrossCheckReporter.emitTampering(
                module: "SimulatorDetector",
                reason: "hmac_invalid"
            )
            finalDetected = verdict.nativeResult || swiftDetected
        } else if !verdict.agreed {
            PMSSLogger.shared.warning(
                "F7 Simulator cross-check mismatch: swift=\(swiftDetected) native=\(verdict.nativeResult) — trusting native",
                module: "AppShield"
            )
            AppShieldCrossCheckReporter.emitTampering(
                module: "SimulatorDetector",
                reason: "swift_native_mismatch"
            )
            finalDetected = verdict.nativeResult
        } else {
            finalDetected = swiftDetected
        }

        return SimulatorDetectionResult(
            isDetected: finalDetected,
            triggeredSignals: signals
        )
    }

    // MARK: - Individual Checks

    /// Checks for simulator-specific environment variables.
    ///
    /// The iOS Simulator runtime sets several environment variables
    /// that are not present on physical devices.
    ///
    /// - Returns: `true` if any simulator environment variable is found.
    public func checkSimulatorEnvironment() -> Bool {
        let env = ProcessInfo.processInfo.environment
        for envVar in Self.simulatorEnvVars {
            if env[envVar] != nil {
                return true
            }
        }
        return false
    }

    /// Checks the runtime architecture for simulator-typical values.
    ///
    /// On Intel Macs, the Simulator runs x86_64 code. On Apple Silicon Macs,
    /// the Simulator runs arm64 code natively, making this check less reliable
    /// on newer hardware. This check is most effective on Intel-based Macs.
    ///
    /// - Returns: `true` if the architecture suggests a simulator.
    public func checkSimulatorArchitecture() -> Bool {
        #if arch(i386) || arch(x86_64)
        // x86 architecture on iOS is always a simulator
        #if os(iOS) || os(tvOS) || os(watchOS)
        return true
        #else
        return false
        #endif
        #else
        return false
        #endif
    }

    /// Checks for simulator-specific filesystem paths.
    ///
    /// Certain paths (e.g., Xcode application bundle, CoreSimulator directory)
    /// only exist in the macOS environment that hosts the Simulator.
    ///
    /// - Returns: `true` if simulator-specific paths are found.
    public func checkSimulatorPaths() -> Bool {
        let fileManager = FileManager.default
        for path in Self.simulatorPaths {
            if fileManager.fileExists(atPath: path) {
                return true
            }
        }
        return false
    }

    /// Checks the compile-time TARGET_OS_SIMULATOR flag.
    ///
    /// This is the most reliable simulator detection method as it is
    /// set by the compiler when building for the Simulator target.
    ///
    /// - Returns: `true` if compiled for the Simulator.
    public func checkCompileTimeFlag() -> Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return false
        #endif
    }

    /// Checks the device model string for simulator indicators.
    ///
    /// On real devices, the hardware model is a device-specific string
    /// (e.g., "iPhone14,2"). In the Simulator, the model can be
    /// identified through the SIMULATOR_MODEL_IDENTIFIER env var
    /// or by checking if the hardware model matches macOS hardware.
    ///
    /// - Returns: `true` if the device model indicates a simulator.
    public func checkDeviceModel() -> Bool {
        // Check the SIMULATOR_MODEL_IDENTIFIER environment variable
        if ProcessInfo.processInfo.environment["SIMULATOR_MODEL_IDENTIFIER"] != nil {
            return true
        }

        // Check hardware machine identifier
        var systemInfo = utsname()
        uname(&systemInfo)
        let machine = withUnsafePointer(to: &systemInfo.machine) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(_SYS_NAMELEN)) { charPtr in
                String(cString: charPtr)
            }
        }

        // On simulator, machine returns the Mac's architecture (x86_64 or arm64)
        // rather than an iPhone/iPad model identifier
        let devicePrefixes = ["iPhone", "iPad", "iPod", "Watch", "AppleTV"]
        let hasDevicePrefix = devicePrefixes.contains { machine.hasPrefix($0) }

        // If the machine string does not start with a known device prefix,
        // it may be a simulator (or macOS). This is a supplementary check.
        if !hasDevicePrefix && !machine.isEmpty {
            return true
        }

        return false
    }

    /// Whether the current build is a debug build.
    ///
    /// Used by the module to determine whether simulator detection
    /// should produce a lower-severity event.
    public var isDebugBuild: Bool {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }
}
