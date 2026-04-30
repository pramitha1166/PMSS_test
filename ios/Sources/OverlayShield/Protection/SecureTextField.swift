// PMSS - PayMedia Mobile Security Suite
// SecureTextField.swift - Custom secure text field for sensitive input
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core
#if canImport(UIKit)
import UIKit
#endif

#if canImport(UIKit) && !os(watchOS)

/// A custom `UITextField` designed for secure input of sensitive data.
///
/// `SecureTextField` provides enhanced security protections beyond the
/// standard `UITextField.isSecureTextEntry`:
///
/// - **System keyboard enforcement**: Blocks third-party keyboards by
///   overriding `textInputMode` to force the system keyboard.
/// - **Secure text entry**: Always enabled; prevents shoulder surfing.
/// - **Paste prevention**: Disables paste functionality to prevent
///   clipboard-based attacks.
/// - **Clipboard clearing**: Automatically clears the clipboard after
///   a configurable delay if secure content was copied.
/// - **Autocomplete prevention**: Disables autocorrection and predictive
///   text to prevent sensitive data from appearing in the keyboard cache.
///
/// ## Usage
///
/// ```swift
/// let secureField = SecureTextField()
/// secureField.placeholder = "Enter PIN"
/// secureField.clipboardClearDelay = 30.0
/// view.addSubview(secureField)
/// ```
@MainActor
public final class SecureTextField: UITextField {

    // MARK: - Properties

    /// The delay in seconds before the clipboard is cleared after
    /// secure content is detected. Defaults to 60 seconds.
    public var clipboardClearDelay: TimeInterval = 60.0

    /// Whether to enforce system-only keyboard input.
    ///
    /// When `true`, third-party keyboards are blocked and only the
    /// system keyboard is used. Defaults to `true`.
    public var enforceSystemKeyboard: Bool = true

    /// Whether to clear the clipboard when the field becomes first responder.
    ///
    /// When `true`, clipboard content is cleared on focus to prevent
    /// pre-loaded paste attacks. Defaults to `false`.
    public var clearClipboardOnFocus: Bool = false

    /// Timer for deferred clipboard clearing.
    private var clipboardClearTimer: Timer?

    /// The content that was in the clipboard before we interacted with it.
    private var previousPasteboardChangeCount: Int = 0

    private let logger = PMSSLogger.shared
    private static let moduleName = "SecureTextField"

    // MARK: - Initialization

    /// Creates a new secure text field.
    public override init(frame: CGRect) {
        super.init(frame: frame)
        configureSecureDefaults()
    }

    /// Creates a new secure text field from a decoder.
    public required init?(coder: NSCoder) {
        super.init(coder: coder)
        configureSecureDefaults()
    }

    deinit {
        clipboardClearTimer?.invalidate()
    }

    // MARK: - Configuration

    private func configureSecureDefaults() {
        // Enable secure text entry
        isSecureTextEntry = true

        // Disable autocorrection and predictive text
        autocorrectionType = .no
        autocapitalizationType = .none
        spellCheckingType = .no

        if #available(iOS 17.0, *) {
            inlinePredictionType = .no
        }

        // Disable smart features that cache input
        smartQuotesType = .no
        smartDashesType = .no
        smartInsertDeleteType = .no

        // Set keyboard type appropriate for secure input
        textContentType = .oneTimeCode // Prevents autofill suggestions

        logger.debug("SecureTextField configured with secure defaults", module: Self.moduleName)
    }

    // MARK: - Keyboard Enforcement

    /// Overrides the text input mode to enforce system keyboard.
    ///
    /// Returns the first system keyboard input mode, blocking third-party
    /// keyboard extensions from being used with this field.
    public override var textInputMode: UITextInputMode? {
        guard enforceSystemKeyboard else {
            return super.textInputMode
        }

        // Find the first system keyboard input mode
        let systemMode = UITextInputMode.activeInputModes.first { mode in
            guard let identifier = mode.value(forKey: "identifier") as? String else {
                // If we cannot determine the identifier, use it as fallback
                return true
            }
            return identifier.hasPrefix("com.apple.")
        }

        return systemMode ?? super.textInputMode
    }

    // MARK: - Paste Prevention

    /// Prevents paste, cut, copy, and other potentially insecure actions.
    public override func canPerformAction(_ action: Selector, withSender sender: Any?) -> Bool {
        // Block paste
        if action == #selector(paste(_:)) {
            return false
        }

        // Block copy (secure text should not be copied)
        if action == #selector(copy(_:)) {
            return false
        }

        // Block cut
        if action == #selector(cut(_:)) {
            return false
        }

        // Block select/selectAll to prevent text selection actions
        if action == #selector(select(_:)) || action == #selector(selectAll(_:)) {
            return false
        }

        // Block share
        if action == NSSelectorFromString("_share:") {
            return false
        }

        // Block look up
        if action == NSSelectorFromString("_define:") {
            return false
        }

        return super.canPerformAction(action, withSender: sender)
    }

    // MARK: - Focus Management

    /// Called when the field becomes the first responder.
    @discardableResult
    public override func becomeFirstResponder() -> Bool {
        previousPasteboardChangeCount = UIPasteboard.general.changeCount

        if clearClipboardOnFocus {
            clearClipboard()
        }

        let result = super.becomeFirstResponder()

        if result {
            logger.debug("SecureTextField became first responder", module: Self.moduleName)
        }

        return result
    }

    /// Called when the field resigns first responder status.
    @discardableResult
    public override func resignFirstResponder() -> Bool {
        let result = super.resignFirstResponder()

        if result {
            // Schedule clipboard clearing if the clipboard changed during input
            if UIPasteboard.general.changeCount != previousPasteboardChangeCount {
                scheduleClipboardClear()
            }

            logger.debug("SecureTextField resigned first responder", module: Self.moduleName)
        }

        return result
    }

    // MARK: - Clipboard Management

    /// Schedules clipboard clearing after the configured delay.
    private func scheduleClipboardClear() {
        clipboardClearTimer?.invalidate()

        clipboardClearTimer = Timer.scheduledTimer(
            withTimeInterval: clipboardClearDelay,
            repeats: false
        ) { [weak self] _ in
            Task { @MainActor in
                self?.clearClipboard()
            }
        }

        logger.debug(
            "Clipboard clear scheduled in \(Int(clipboardClearDelay))s",
            module: Self.moduleName
        )
    }

    /// Clears the system clipboard.
    private func clearClipboard() {
        UIPasteboard.general.items = []
        logger.debug("Clipboard cleared for security", module: Self.moduleName)
    }

    // MARK: - Secure Text Entry Enforcement

    /// Ensures secure text entry cannot be disabled.
    public override var isSecureTextEntry: Bool {
        get { return true }
        set {
            // Always enforce secure text entry; ignore attempts to disable
            super.isSecureTextEntry = true
            if !newValue {
                logger.warning(
                    "Attempt to disable secure text entry was blocked",
                    module: Self.moduleName
                )
            }
        }
    }
}

#endif
