// PMSS - PayMedia Mobile Security Suite
// KeyboardDetector.swift - Third-party keyboard detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core
#if canImport(UIKit)
import UIKit
#endif

/// Result of a keyboard detection check.
///
/// Contains information about detected third-party keyboards and
/// whether any untrusted keyboards are currently active.
public struct KeyboardDetectionResult: Sendable {
    /// Whether a third-party (non-system) keyboard is currently active.
    public let isThirdPartyKeyboardActive: Bool

    /// The bundle identifier of the active keyboard, if available.
    public let activeKeyboardIdentifier: String?

    /// Whether the active keyboard is in the trusted whitelist.
    public let isTrusted: Bool

    /// List of all detected third-party keyboard identifiers.
    public let thirdPartyKeyboardIds: [String]

    /// Human-readable description of the keyboard state.
    public let description: String

    /// Creates a safe result (system keyboard active).
    public static let safe = KeyboardDetectionResult(
        isThirdPartyKeyboardActive: false,
        activeKeyboardIdentifier: nil,
        isTrusted: true,
        thirdPartyKeyboardIds: [],
        description: "System keyboard active"
    )
}

/// Detects third-party keyboards and monitors keyboard changes.
///
/// `KeyboardDetector` monitors `UITextInputMode` changes to detect when a
/// third-party keyboard is activated. It maintains a whitelist of trusted
/// keyboard bundle identifiers and alerts when an untrusted keyboard is
/// used during sensitive input.
///
/// On iOS, third-party keyboards can potentially log keystrokes, making
/// them a security concern for sensitive input fields like passwords,
/// PINs, and financial data.
///
/// ## Usage
///
/// ```swift
/// let detector = KeyboardDetector(
///     trustedKeyboardIds: ["com.example.trusted-keyboard"]
/// )
/// detector.onUntrustedKeyboardDetected = { result in
///     // Alert user about untrusted keyboard
/// }
/// detector.startMonitoring()
/// ```
public final class KeyboardDetector: @unchecked Sendable {

    // MARK: - Properties

    /// Callback invoked when an untrusted third-party keyboard is detected.
    ///
    /// Called on the main thread when the active keyboard changes to one
    /// not in the trusted whitelist.
    public var onUntrustedKeyboardDetected: (@Sendable (KeyboardDetectionResult) -> Void)?

    /// Callback invoked on any keyboard change (trusted or not).
    public var onKeyboardChanged: (@Sendable (KeyboardDetectionResult) -> Void)?

    /// Whether the detector is actively monitoring.
    public private(set) var isMonitoring: Bool = false

    /// Bundle identifiers of trusted third-party keyboards.
    public private(set) var trustedKeyboardIds: Set<String>

    /// The most recent detection result.
    public private(set) var lastResult: KeyboardDetectionResult = .safe

    private let lock = NSLock()
    private let logger = PMSSLogger.shared
    private static let moduleName = "KeyboardDetector"

    /// Known system keyboard identifier prefixes.
    private static let systemKeyboardPrefixes = [
        "com.apple."
    ]

    // MARK: - Initialization

    /// Creates a new keyboard detector.
    ///
    /// - Parameter trustedKeyboardIds: Set of trusted third-party keyboard
    ///   bundle identifiers. System keyboards are always trusted.
    public init(trustedKeyboardIds: Set<String> = []) {
        self.trustedKeyboardIds = trustedKeyboardIds
    }

    deinit {
        stopMonitoring()
    }

    // MARK: - Configuration

    /// Updates the set of trusted keyboard identifiers.
    ///
    /// - Parameter ids: The new set of trusted keyboard bundle identifiers.
    public func updateTrustedKeyboards(_ ids: Set<String>) {
        lock.lock()
        trustedKeyboardIds = ids
        lock.unlock()

        logger.debug(
            "Trusted keyboards updated: \(ids.count) entries",
            module: Self.moduleName
        )

        // Re-evaluate current state
        performCheck()
    }

    // MARK: - Monitoring

    /// Starts monitoring for keyboard changes.
    ///
    /// Registers for `UITextInputMode.currentInputModeDidChangeNotification`
    /// and performs an initial keyboard check.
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
            selector: #selector(handleInputModeChange),
            name: UITextInputMode.currentInputModeDidChangeNotification,
            object: nil
        )
        #endif

        logger.info("Keyboard monitoring started", module: Self.moduleName)

        // Perform initial check
        performCheck()
    }

    /// Stops monitoring for keyboard changes.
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
            name: UITextInputMode.currentInputModeDidChangeNotification,
            object: nil
        )
        #endif

        logger.info("Keyboard monitoring stopped", module: Self.moduleName)
    }

    /// Performs an immediate check of the active keyboard.
    ///
    /// - Returns: The current ``KeyboardDetectionResult``.
    @discardableResult
    public func performCheck() -> KeyboardDetectionResult {
        let result = evaluateKeyboardState()

        lock.lock()
        let previousResult = lastResult
        lastResult = result
        lock.unlock()

        // Notify on any change
        if result.activeKeyboardIdentifier != previousResult.activeKeyboardIdentifier {
            onKeyboardChanged?(result)
        }

        // Notify on untrusted keyboard
        if result.isThirdPartyKeyboardActive && !result.isTrusted {
            logger.warning(
                "Untrusted keyboard detected: \(result.activeKeyboardIdentifier ?? "unknown")",
                module: Self.moduleName
            )
            onUntrustedKeyboardDetected?(result)
        }

        return result
    }

    // MARK: - Internal (visible for testing)

    /// Evaluates keyboard state with a given set of input mode identifiers.
    ///
    /// This method exists for testability, allowing injection of fake identifiers.
    ///
    /// - Parameters:
    ///   - activeIdentifier: The identifier of the currently active input mode.
    ///   - allIdentifiers: All available input mode identifiers.
    /// - Returns: The detection result.
    internal func evaluateKeyboardState(
        activeIdentifier: String? = nil,
        allIdentifiers: [String] = []
    ) -> KeyboardDetectionResult {
        #if canImport(UIKit) && !os(watchOS)
        let active = activeIdentifier ?? currentActiveKeyboardIdentifier()
        let allIds = allIdentifiers.isEmpty ? installedKeyboardIdentifiers() : allIdentifiers
        #else
        let active = activeIdentifier
        let allIds = allIdentifiers
        #endif

        let thirdPartyIds = allIds.filter { id in
            !Self.systemKeyboardPrefixes.contains(where: { id.hasPrefix($0) })
        }

        let isThirdParty: Bool
        let isTrusted: Bool

        if let activeId = active {
            isThirdParty = !Self.systemKeyboardPrefixes.contains(where: { activeId.hasPrefix($0) })
            lock.lock()
            isTrusted = !isThirdParty || trustedKeyboardIds.contains(activeId)
            lock.unlock()
        } else {
            isThirdParty = false
            isTrusted = true
        }

        let description: String
        if isThirdParty {
            if isTrusted {
                description = "Trusted third-party keyboard active: \(active ?? "unknown")"
            } else {
                description = "Untrusted third-party keyboard active: \(active ?? "unknown")"
            }
        } else {
            description = "System keyboard active"
        }

        return KeyboardDetectionResult(
            isThirdPartyKeyboardActive: isThirdParty,
            activeKeyboardIdentifier: active,
            isTrusted: isTrusted,
            thirdPartyKeyboardIds: thirdPartyIds,
            description: description
        )
    }

    // MARK: - Private

    #if canImport(UIKit) && !os(watchOS)
    /// Returns the identifier of the currently active keyboard.
    private func currentActiveKeyboardIdentifier() -> String? {
        let inputModes = UITextInputMode.activeInputModes
        // The current input mode is the first in the active list
        guard let currentMode = inputModes.first else { return nil }

        // UITextInputMode does not expose a bundle identifier directly.
        // We use the primaryLanguage and the value(forKey:) approach for
        // the extended keyboard identifier.
        if let identifier = currentMode.value(forKey: "identifier") as? String {
            return identifier
        }

        return currentMode.primaryLanguage
    }

    /// Returns identifiers of all installed keyboards.
    private func installedKeyboardIdentifiers() -> [String] {
        return UITextInputMode.activeInputModes.compactMap { mode in
            if let identifier = mode.value(forKey: "identifier") as? String {
                return identifier
            }
            return mode.primaryLanguage
        }
    }
    #endif

    // MARK: - Notification Handlers

    @objc private func handleInputModeChange(_ notification: Notification) {
        logger.debug(
            "UITextInputMode.currentInputModeDidChangeNotification received",
            module: Self.moduleName
        )
        performCheck()
    }
}
