// PMSS - PayMedia Mobile Security Suite
// ScreenshotDetector.swift - Screenshot event detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core
#if canImport(UIKit)
import UIKit
#endif

/// Result of a screenshot detection event.
///
/// Contains metadata about the screenshot event, including frequency
/// information for anomaly detection.
public struct ScreenshotDetectionResult: Sendable {
    /// The timestamp when the screenshot was detected.
    public let timestamp: Date

    /// The number of screenshots taken within the current rolling window.
    public let recentCount: Int

    /// Whether the screenshot frequency exceeds the anomaly threshold.
    public let isAnomalous: Bool

    /// Human-readable description of the event.
    public let description: String
}

/// Detects screenshot events and tracks frequency for anomaly detection.
///
/// `ScreenshotDetector` registers for `UIApplication.userDidTakeScreenshotNotification`
/// to detect when the user captures the screen. It maintains a rolling window of
/// recent screenshot timestamps to detect unusually high frequency, which may
/// indicate automated screen scraping.
///
/// ## Usage
///
/// ```swift
/// let detector = ScreenshotDetector(anomalyThreshold: 5)
/// detector.onScreenshotDetected = { result in
///     if result.isAnomalous {
///         // Unusually high screenshot frequency
///     }
/// }
/// detector.startMonitoring()
/// ```
public final class ScreenshotDetector: @unchecked Sendable {

    // MARK: - Properties

    /// Callback invoked when a screenshot is detected.
    ///
    /// Called on the main thread each time a screenshot notification fires.
    public var onScreenshotDetected: (@Sendable (ScreenshotDetectionResult) -> Void)?

    /// Whether the detector is actively monitoring.
    public private(set) var isMonitoring: Bool = false

    /// The maximum number of screenshots per minute before flagging as anomalous.
    public let anomalyThreshold: Int

    /// The most recent detection result, or `nil` if no screenshots have been detected.
    public private(set) var lastResult: ScreenshotDetectionResult?

    /// Timestamps of recent screenshots within the rolling window.
    private var recentTimestamps: [Date] = []

    /// Rolling window duration in seconds (60 seconds = 1 minute).
    private static let windowDuration: TimeInterval = 60.0

    private let lock = NSLock()
    private let logger = PMSSLogger.shared
    private static let moduleName = "ScreenshotDetector"

    // MARK: - Initialization

    /// Creates a new screenshot detector.
    ///
    /// - Parameter anomalyThreshold: The maximum screenshots per minute before
    ///   the frequency is considered anomalous. Defaults to `5`.
    public init(anomalyThreshold: Int = 5) {
        self.anomalyThreshold = anomalyThreshold
    }

    deinit {
        stopMonitoring()
    }

    // MARK: - Monitoring

    /// Starts monitoring for screenshot events.
    ///
    /// Registers for `UIApplication.userDidTakeScreenshotNotification`.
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
            selector: #selector(handleScreenshot),
            name: UIApplication.userDidTakeScreenshotNotification,
            object: nil
        )
        #endif

        logger.info("Screenshot monitoring started", module: Self.moduleName)
    }

    /// Stops monitoring for screenshot events.
    ///
    /// Removes the notification observer. Safe to call multiple times.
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
            name: UIApplication.userDidTakeScreenshotNotification,
            object: nil
        )
        #endif

        logger.info("Screenshot monitoring stopped", module: Self.moduleName)
    }

    /// Resets the screenshot frequency tracking data.
    ///
    /// Clears all recorded timestamps and the last result. Useful when
    /// the user navigates away from a sensitive screen.
    public func resetFrequencyTracking() {
        lock.lock()
        recentTimestamps.removeAll()
        lastResult = nil
        lock.unlock()

        logger.debug("Screenshot frequency tracking reset", module: Self.moduleName)
    }

    /// Returns the current count of screenshots within the rolling window.
    ///
    /// - Returns: Number of recent screenshots.
    public func currentFrequency() -> Int {
        lock.lock()
        pruneExpiredTimestamps()
        let count = recentTimestamps.count
        lock.unlock()
        return count
    }

    // MARK: - Internal (visible for testing)

    /// Records a screenshot event and evaluates frequency.
    ///
    /// This method is called by the notification handler but is also
    /// accessible for testing purposes.
    ///
    /// - Parameter timestamp: The time the screenshot was taken. Defaults to now.
    /// - Returns: The detection result.
    @discardableResult
    internal func recordScreenshot(at timestamp: Date = Date()) -> ScreenshotDetectionResult {
        lock.lock()
        recentTimestamps.append(timestamp)
        pruneExpiredTimestamps()

        let count = recentTimestamps.count
        let anomalous = count >= anomalyThreshold
        lock.unlock()

        let description: String
        if anomalous {
            description = "Screenshot detected (\(count) in last 60s, exceeds threshold of \(anomalyThreshold))"
        } else {
            description = "Screenshot detected (\(count) in last 60s)"
        }

        let result = ScreenshotDetectionResult(
            timestamp: timestamp,
            recentCount: count,
            isAnomalous: anomalous,
            description: description
        )

        lock.lock()
        lastResult = result
        lock.unlock()

        if anomalous {
            logger.warning(description, module: Self.moduleName)
        } else {
            logger.info("Screenshot detected", module: Self.moduleName)
        }

        onScreenshotDetected?(result)

        return result
    }

    // MARK: - Private

    /// Removes timestamps older than the rolling window. Must be called under lock.
    private func pruneExpiredTimestamps() {
        let cutoff = Date().addingTimeInterval(-Self.windowDuration)
        recentTimestamps.removeAll { $0 < cutoff }
    }

    // MARK: - Notification Handlers

    @objc private func handleScreenshot(_ notification: Notification) {
        logger.debug(
            "UIApplication.userDidTakeScreenshotNotification received",
            module: Self.moduleName
        )
        recordScreenshot()
    }
}
