// PMSS - PayMedia Mobile Security Suite
// ScreenCaptureDetector.swift - Screen capture and recording detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core
#if canImport(UIKit)
import UIKit
#endif

/// Result of a screen capture detection check.
///
/// Contains the capture state and any associated threat details.
public struct ScreenCaptureDetectionResult: Sendable {
    /// Whether screen capture or recording is currently active.
    public let isCaptured: Bool

    /// Whether an external display or AirPlay mirror is connected.
    public let isExternalDisplayConnected: Bool

    /// The number of connected screens (including the built-in display).
    public let connectedScreenCount: Int

    /// Human-readable description of the capture state.
    public let description: String

    /// Creates a safe (no capture) result.
    public static let safe = ScreenCaptureDetectionResult(
        isCaptured: false,
        isExternalDisplayConnected: false,
        connectedScreenCount: 1,
        description: "No screen capture detected"
    )
}

/// Detects screen capture, recording, mirroring, and AirPlay sessions.
///
/// `ScreenCaptureDetector` monitors the device for active screen recording
/// and external display connections using system notifications and property checks:
///
/// - `UIScreen.capturedDidChangeNotification` for recording state changes
/// - `UIScreen.didConnectNotification` / `UIScreen.didDisconnectNotification` for mirroring
/// - `UIScreen.main.isCaptured` property for current capture state
///
/// ## Usage
///
/// ```swift
/// let detector = ScreenCaptureDetector()
/// detector.onCaptureStateChanged = { result in
///     if result.isCaptured {
///         // Screen is being recorded or mirrored
///     }
/// }
/// detector.startMonitoring()
/// ```
public final class ScreenCaptureDetector: @unchecked Sendable {

    // MARK: - Properties

    /// Callback invoked when the screen capture state changes.
    ///
    /// Called on the main thread whenever recording starts or stops,
    /// or when an external display is connected or disconnected.
    public var onCaptureStateChanged: (@Sendable (ScreenCaptureDetectionResult) -> Void)?

    /// Whether the detector is actively monitoring.
    public private(set) var isMonitoring: Bool = false

    /// The most recent detection result.
    public private(set) var lastResult: ScreenCaptureDetectionResult = .safe

    private let lock = NSLock()
    private let logger = PMSSLogger.shared
    private static let moduleName = "ScreenCaptureDetector"

    // MARK: - Initialization

    /// Creates a new screen capture detector.
    public init() {}

    deinit {
        stopMonitoring()
    }

    // MARK: - Monitoring

    /// Starts monitoring for screen capture and recording events.
    ///
    /// Registers for system notifications and performs an initial capture check.
    /// Calling this when already monitoring has no effect.
    public func startMonitoring() {
        lock.lock()
        guard !isMonitoring else {
            lock.unlock()
            return
        }
        isMonitoring = true
        lock.unlock()

        #if canImport(UIKit) && !os(watchOS)
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleCapturedDidChange),
            name: UIScreen.capturedDidChangeNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleScreenDidConnect),
            name: UIScreen.didConnectNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleScreenDidDisconnect),
            name: UIScreen.didDisconnectNotification,
            object: nil
        )
        #endif

        logger.info("Screen capture monitoring started", module: Self.moduleName)

        // Perform initial check
        performCheck()
    }

    /// Stops monitoring for screen capture events.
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

        #if canImport(UIKit) && !os(watchOS)
        NotificationCenter.default.removeObserver(
            self,
            name: UIScreen.capturedDidChangeNotification,
            object: nil
        )
        NotificationCenter.default.removeObserver(
            self,
            name: UIScreen.didConnectNotification,
            object: nil
        )
        NotificationCenter.default.removeObserver(
            self,
            name: UIScreen.didDisconnectNotification,
            object: nil
        )
        #endif

        logger.info("Screen capture monitoring stopped", module: Self.moduleName)
    }

    /// Performs an immediate check of the screen capture state.
    ///
    /// - Returns: The current ``ScreenCaptureDetectionResult``.
    @discardableResult
    public func performCheck() -> ScreenCaptureDetectionResult {
        let result = checkCaptureState()

        lock.lock()
        let previousResult = lastResult
        lastResult = result
        lock.unlock()

        if result.isCaptured != previousResult.isCaptured ||
            result.isExternalDisplayConnected != previousResult.isExternalDisplayConnected {
            logger.warning(
                "Capture state changed: \(result.description)",
                module: Self.moduleName
            )
            onCaptureStateChanged?(result)
        }

        return result
    }

    // MARK: - Private

    private func checkCaptureState() -> ScreenCaptureDetectionResult {
        #if canImport(UIKit) && !os(watchOS)
        let isCaptured = UIScreen.main.isCaptured
        let screens = UIScreen.screens
        let externalDisplayConnected = screens.count > 1
        let screenCount = screens.count

        var descriptions: [String] = []
        if isCaptured {
            descriptions.append("Screen recording or AirPlay mirroring active")
        }
        if externalDisplayConnected {
            descriptions.append("\(screenCount - 1) external display(s) connected")
        }

        let description = descriptions.isEmpty
            ? "No screen capture detected"
            : descriptions.joined(separator: "; ")

        return ScreenCaptureDetectionResult(
            isCaptured: isCaptured,
            isExternalDisplayConnected: externalDisplayConnected,
            connectedScreenCount: screenCount,
            description: description
        )
        #else
        return .safe
        #endif
    }

    // MARK: - Notification Handlers

    @objc private func handleCapturedDidChange(_ notification: Notification) {
        logger.debug("UIScreen.capturedDidChangeNotification received", module: Self.moduleName)
        performCheck()
    }

    @objc private func handleScreenDidConnect(_ notification: Notification) {
        logger.debug("UIScreen.didConnectNotification received", module: Self.moduleName)
        performCheck()
    }

    @objc private func handleScreenDidDisconnect(_ notification: Notification) {
        logger.debug("UIScreen.didDisconnectNotification received", module: Self.moduleName)
        performCheck()
    }
}
