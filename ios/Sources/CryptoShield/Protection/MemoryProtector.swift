// PMSS - PayMedia Mobile Security Suite
// MemoryProtector.swift - Sensitive data memory protection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core
#if canImport(UIKit)
import UIKit
#endif

/// Protects sensitive data in memory from extraction attacks.
///
/// `MemoryProtector` provides several memory protection mechanisms:
///
/// - **SecureData wrapper** - A `Data` wrapper that automatically zeroes
///   its contents on deinitialization to prevent memory scanning.
/// - **Clipboard monitoring** - Clears the pasteboard after a configurable
///   delay to prevent clipboard sniffing.
/// - **Background clearing** - Zeros registered sensitive fields when the
///   app enters the background to prevent memory dumps.
///
/// ## Usage
///
/// ```swift
/// // Use SecureData for sensitive values
/// let apiKey = SecureData(Data("secret-key".utf8))
/// // apiKey is automatically zeroed when it goes out of scope
///
/// // Register fields for background clearing
/// MemoryProtector.shared.registerSensitiveField(myTextField)
/// ```
///
/// ## Thread Safety
///
/// `MemoryProtector` uses `@unchecked Sendable` with internal locking
/// for thread-safe access to registered fields and clipboard monitoring state.
public final class MemoryProtector: @unchecked Sendable {

    // MARK: - Singleton

    /// Shared memory protector instance.
    public static let shared = MemoryProtector()

    // MARK: - Properties

    /// Internal lock for thread-safe state management.
    private let lock = NSLock()

    /// Whether the protector is currently active.
    private var _isActive = false

    /// Whether the protector is active.
    public var isActive: Bool {
        lock.withLock { _isActive }
    }

    /// Registered cleanup handlers for background transitions.
    private var cleanupHandlers: [String: () -> Void] = [:]

    /// Clipboard monitoring task.
    private var clipboardMonitorTask: Task<Void, Never>?

    /// The delay before clearing the clipboard (seconds).
    private var clipboardClearDelay: TimeInterval = 60

    /// The last clipboard change count to detect new clipboard content.
    private var lastClipboardChangeCount: Int = 0

    /// Logger module name.
    private static let logModule = "CryptoShield.MemoryProtector"

    // MARK: - Initialization

    private init() {}

    // MARK: - Lifecycle

    /// Starts memory protection monitoring.
    ///
    /// Registers for application lifecycle notifications to clear
    /// sensitive data on background transitions and begins clipboard
    /// monitoring.
    ///
    /// - Parameter clipboardDelay: Delay in seconds before clearing clipboard. Defaults to 60.
    public func start(clipboardDelay: TimeInterval = 60) {
        lock.withLock {
            guard !_isActive else { return }
            _isActive = true
            clipboardClearDelay = clipboardDelay
        }

        registerLifecycleObservers()
        startClipboardMonitoring()

        PMSSLogger.shared.info(
            "Memory protector started",
            module: Self.logModule
        )
    }

    /// Stops memory protection monitoring.
    ///
    /// Unregisters lifecycle observers and stops clipboard monitoring.
    public func stop() {
        lock.withLock {
            _isActive = false
        }

        clipboardMonitorTask?.cancel()
        clipboardMonitorTask = nil

        #if canImport(UIKit)
        NotificationCenter.default.removeObserver(self)
        #endif

        PMSSLogger.shared.info(
            "Memory protector stopped",
            module: Self.logModule
        )
    }

    // MARK: - Sensitive Field Registration

    /// Registers a cleanup handler to be called when the app enters the background.
    ///
    /// Use this to register fields or data stores that should be cleared when
    /// the app is backgrounded.
    ///
    /// - Parameters:
    ///   - identifier: A unique identifier for this handler.
    ///   - handler: The cleanup closure to execute.
    public func registerCleanupHandler(identifier: String, handler: @escaping @Sendable () -> Void) {
        lock.withLock {
            cleanupHandlers[identifier] = handler
        }

        PMSSLogger.shared.debug(
            "Registered cleanup handler: \(identifier)",
            module: Self.logModule
        )
    }

    /// Unregisters a previously registered cleanup handler.
    ///
    /// - Parameter identifier: The identifier of the handler to remove.
    public func unregisterCleanupHandler(identifier: String) {
        lock.withLock {
            _ = cleanupHandlers.removeValue(forKey: identifier)
        }
    }

    // MARK: - Manual Clearing

    /// Executes all registered cleanup handlers immediately.
    ///
    /// Call this when you need to clear all sensitive data from memory
    /// outside of the automatic background clearing.
    public func clearAllSensitiveData() {
        let handlers = lock.withLock { Array(cleanupHandlers.values) }

        for handler in handlers {
            handler()
        }

        PMSSLogger.shared.debug(
            "Executed \(handlers.count) cleanup handler(s)",
            module: Self.logModule
        )
    }

    // MARK: - Clipboard Management

    /// Clears the system clipboard.
    ///
    /// Replaces the clipboard contents with an empty string to prevent
    /// clipboard sniffing of sensitive data.
    public func clearClipboard() {
        #if canImport(UIKit)
        DispatchQueue.main.async {
            UIPasteboard.general.string = ""
            PMSSLogger.shared.debug(
                "Clipboard cleared",
                module: Self.logModule
            )
        }
        #endif
    }

    /// Schedules the clipboard to be cleared after the configured delay.
    ///
    /// Use this after programmatically placing sensitive data on the clipboard
    /// to ensure it is cleared after a brief period.
    public func scheduleClipboardClear() {
        let delay = lock.withLock { clipboardClearDelay }

        Task { @MainActor in
            try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            #if canImport(UIKit)
            UIPasteboard.general.string = ""
            #endif
            PMSSLogger.shared.debug(
                "Scheduled clipboard clear executed after \(Int(delay))s",
                module: Self.logModule
            )
        }
    }

    // MARK: - Memory Zeroing Utilities

    /// Securely zeros a mutable Data buffer.
    ///
    /// Uses `withUnsafeMutableBytes` to directly overwrite the buffer
    /// contents with zeros, preventing compiler optimization from
    /// eliminating the write.
    ///
    /// - Parameter data: The mutable Data to zero.
    public static func zeroMemory(_ data: inout Data) {
        data.withUnsafeMutableBytes { buffer in
            guard let baseAddress = buffer.baseAddress else { return }
            memset_s(baseAddress, buffer.count, 0, buffer.count)
        }
    }

    /// Securely zeros an array of bytes.
    ///
    /// - Parameter bytes: The mutable byte array to zero.
    public static func zeroMemory(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBufferPointer { buffer in
            guard let baseAddress = buffer.baseAddress else { return }
            memset_s(baseAddress, buffer.count, 0, buffer.count)
        }
    }

    // MARK: - Private Helpers

    /// Registers for app lifecycle notifications.
    private func registerLifecycleObservers() {
        #if canImport(UIKit) && !os(watchOS)
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(appWillResignActive),
            name: UIApplication.willResignActiveNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(appDidEnterBackground),
            name: UIApplication.didEnterBackgroundNotification,
            object: nil
        )
        #endif
    }

    @objc private func appWillResignActive() {
        PMSSLogger.shared.debug(
            "App resigning active; clearing sensitive data",
            module: Self.logModule
        )
        clearAllSensitiveData()
    }

    @objc private func appDidEnterBackground() {
        PMSSLogger.shared.debug(
            "App entered background; clearing sensitive data",
            module: Self.logModule
        )
        clearAllSensitiveData()
    }

    /// Starts clipboard content monitoring.
    private func startClipboardMonitoring() {
        clipboardMonitorTask?.cancel()

        #if canImport(UIKit)
        lastClipboardChangeCount = UIPasteboard.general.changeCount
        #endif

        clipboardMonitorTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 5_000_000_000) // Check every 5 seconds

                guard !Task.isCancelled else { break }
                guard let self = self, self.isActive else { break }

                #if canImport(UIKit)
                await MainActor.run {
                    let currentCount = UIPasteboard.general.changeCount
                    let lastCount = self.lock.withLock { self.lastClipboardChangeCount }

                    if currentCount != lastCount {
                        self.lock.withLock {
                            self.lastClipboardChangeCount = currentCount
                        }

                        // Schedule clipboard clear after delay
                        self.scheduleClipboardClear()
                    }
                }
                #endif
            }
        }
    }
}

// MARK: - SecureData

/// A `Data` wrapper that automatically zeroes its contents on deinitialization.
///
/// Use `SecureData` to hold sensitive values (passwords, keys, tokens) in memory.
/// When the `SecureData` instance is deallocated, its backing buffer is explicitly
/// zeroed to prevent the data from being recovered via memory scanning.
///
/// ```swift
/// func processSecret() {
///     let secret = SecureData(Data("my-secret".utf8))
///     // Use secret.data for operations
///     // ...
///     // secret is automatically zeroed when it goes out of scope
/// }
/// ```
///
/// ## Important
///
/// - Prefer `SecureData` over `String` for sensitive values, as `String`
///   may create copies during operations.
/// - Do not extract the backing `Data` into long-lived variables.
public final class SecureData: @unchecked Sendable {

    // MARK: - Properties

    /// The underlying mutable data buffer.
    private var _data: Data

    /// A read-only view of the data.
    public var data: Data {
        _data
    }

    /// The number of bytes in the secure data.
    public var count: Int {
        _data.count
    }

    /// Whether the data is empty.
    public var isEmpty: Bool {
        _data.isEmpty
    }

    // MARK: - Initialization

    /// Creates a `SecureData` instance from a `Data` value.
    ///
    /// The input data is copied into the secure buffer.
    ///
    /// - Parameter data: The data to protect.
    public init(_ data: Data) {
        self._data = data
    }

    /// Creates a `SecureData` instance from a byte array.
    ///
    /// - Parameter bytes: The bytes to protect.
    public init(_ bytes: [UInt8]) {
        self._data = Data(bytes)
    }

    /// Creates a `SecureData` instance from a UTF-8 string.
    ///
    /// - Parameter string: The string to protect.
    public init(_ string: String) {
        self._data = Data(string.utf8)
    }

    /// Creates a `SecureData` instance with the specified size, filled with zeros.
    ///
    /// - Parameter count: The number of bytes.
    public init(count: Int) {
        self._data = Data(count: count)
    }

    deinit {
        zero()
    }

    // MARK: - Operations

    /// Provides read-only access to the data via a closure.
    ///
    /// This is the preferred way to use the data, as it avoids creating
    /// copies and ensures the data stays within the secure buffer.
    ///
    /// - Parameter body: A closure receiving the data.
    /// - Returns: The result of the closure.
    public func withData<T>(_ body: (Data) throws -> T) rethrows -> T {
        try body(_data)
    }

    /// Provides mutable access to the underlying bytes.
    ///
    /// - Parameter body: A closure receiving a mutable buffer pointer.
    /// - Returns: The result of the closure.
    public func withUnsafeMutableBytes<T>(
        _ body: (UnsafeMutableRawBufferPointer) throws -> T
    ) rethrows -> T {
        try _data.withUnsafeMutableBytes(body)
    }

    /// Explicitly zeroes the data buffer.
    ///
    /// This is called automatically on deinit, but can be called
    /// manually to clear the data before the object is deallocated.
    public func zero() {
        _data.withUnsafeMutableBytes { buffer in
            guard let baseAddress = buffer.baseAddress else { return }
            memset_s(baseAddress, buffer.count, 0, buffer.count)
        }
    }

    /// Appends data to the secure buffer.
    ///
    /// - Parameter data: The data to append.
    public func append(_ data: Data) {
        _data.append(data)
    }
}
