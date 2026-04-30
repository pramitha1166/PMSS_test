// PMSS - PayMedia Mobile Security Suite
// PMSSLogger.swift - Internal logging utility
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import os.log

/// Internal logger for the PMSS SDK.
///
/// Uses Apple's unified logging system (`os.Logger`) for structured, performant
/// logging that integrates with Console.app and Instruments.
///
/// Log levels control verbosity:
/// - `.debug`: Detailed diagnostic information (disabled in production).
/// - `.info`: General operational messages.
/// - `.warning`: Potential issues that do not block functionality.
/// - `.error`: Errors requiring attention.
/// - `.critical`: Fatal errors that may cause SDK failure.
///
/// ```swift
/// PMSSLogger.shared.configure(level: .info)
/// PMSSLogger.shared.info("SDK initialized", module: "Core")
/// ```
public final class PMSSLogger: @unchecked Sendable {

    // MARK: - Log Level

    /// Log level controlling which messages are emitted.
    public enum Level: Int, Comparable, Sendable {
        case debug = 0
        case info = 1
        case warning = 2
        case error = 3
        case critical = 4
        case none = 5

        public static func < (lhs: Level, rhs: Level) -> Bool {
            lhs.rawValue < rhs.rawValue
        }
    }

    // MARK: - Singleton

    /// Shared logger instance.
    public static let shared = PMSSLogger()

    // MARK: - Properties

    private let osLogger: os.Logger
    private let lock = NSLock()
    private var _level: Level = .info

    /// The current minimum log level. Messages below this level are suppressed.
    public var level: Level {
        get { lock.withLock { _level } }
        set { lock.withLock { _level = newValue } }
    }

    // MARK: - Initialization

    private init() {
        self.osLogger = os.Logger(subsystem: "com.paymedia.pmss", category: "PMSS")
    }

    // MARK: - Configuration

    /// Configures the logger's minimum output level.
    ///
    /// - Parameter level: The minimum level for messages to be emitted.
    public func configure(level: Level) {
        self.level = level
    }

    // MARK: - Logging Methods

    /// Logs a debug-level message.
    ///
    /// - Parameters:
    ///   - message: The log message.
    ///   - module: The originating module name.
    public func debug(_ message: String, module: String = "Core") {
        log(message, level: .debug, module: module)
    }

    /// Logs an info-level message.
    ///
    /// - Parameters:
    ///   - message: The log message.
    ///   - module: The originating module name.
    public func info(_ message: String, module: String = "Core") {
        log(message, level: .info, module: module)
    }

    /// Logs a warning-level message.
    ///
    /// - Parameters:
    ///   - message: The log message.
    ///   - module: The originating module name.
    public func warning(_ message: String, module: String = "Core") {
        log(message, level: .warning, module: module)
    }

    /// Logs an error-level message.
    ///
    /// - Parameters:
    ///   - message: The log message.
    ///   - module: The originating module name.
    public func error(_ message: String, module: String = "Core") {
        log(message, level: .error, module: module)
    }

    /// Logs a critical-level message.
    ///
    /// - Parameters:
    ///   - message: The log message.
    ///   - module: The originating module name.
    public func critical(_ message: String, module: String = "Core") {
        log(message, level: .critical, module: module)
    }

    // MARK: - Internal

    private func log(_ message: String, level: Level, module: String) {
        guard level >= self.level else { return }

        let formattedMessage = "[\(module)] \(message)"

        if #available(macOS 11.0, iOS 14.0, *) {
            switch level {
            case .debug:
                osLogger.debug("\(formattedMessage, privacy: .public)")
            case .info:
                osLogger.info("\(formattedMessage, privacy: .public)")
            case .warning:
                osLogger.warning("\(formattedMessage, privacy: .public)")
            case .error:
                osLogger.error("\(formattedMessage, privacy: .public)")
            case .critical:
                osLogger.critical("\(formattedMessage, privacy: .public)")
            case .none:
                break
            }
        }
    }
}
