// PMSS - PayMedia Mobile Security Suite
// SecureWindowManager.swift - Secure window and screenshot prevention
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core
#if canImport(UIKit)
import UIKit
#endif

/// Manages secure window protections against screen capture and background snapshots.
///
/// `SecureWindowManager` provides two primary protections:
///
/// 1. **Screenshot Prevention**: Uses the `UITextField.isSecureTextEntry` technique
///    to prevent screen capture. An invisible secure text field is added as a subview,
///    which causes iOS to black out the protected content in screenshots and recordings.
///
/// 2. **Background Blur**: Applies a blur overlay when the app enters the background
///    to prevent sensitive content from appearing in the task switcher snapshot.
///
/// ## Usage
///
/// ```swift
/// let manager = SecureWindowManager(blurStyle: .regular)
///
/// // Protect a specific view from screenshots
/// manager.secureView(sensitiveView)
///
/// // Enable background blur on the main window
/// manager.enableBackgroundBlur(on: window)
/// ```
///
/// ## Thread Safety
///
/// All UI operations are dispatched to the main thread. The manager is safe
/// to configure from any thread.
public final class SecureWindowManager: @unchecked Sendable {

    // MARK: - Properties

    /// Whether background blur protection is currently active.
    public private(set) var isBlurActive: Bool = false

    /// Whether the manager is actively protecting.
    public private(set) var isActive: Bool = false

    #if canImport(UIKit)
    /// The blur effect style used for background protection.
    public var blurStyle: UIBlurEffect.Style {
        get { lock.withLock { _blurStyle } }
        set { lock.withLock { _blurStyle = newValue } }
    }
    private var _blurStyle: UIBlurEffect.Style = .regular
    #endif

    /// Whether to enable background blur protection.
    public var enableBackgroundBlur: Bool {
        get { lock.withLock { _enableBackgroundBlur } }
        set { lock.withLock { _enableBackgroundBlur = newValue } }
    }
    private var _enableBackgroundBlur: Bool = true

    private let lock = NSLock()
    private let logger = PMSSLogger.shared
    private static let moduleName = "SecureWindowManager"

    #if canImport(UIKit)
    /// The blur view used for background protection.
    private var blurView: UIVisualEffectView?

    /// Map of protected views to their secure text field overlays.
    private var securedViews: [ObjectIdentifier: UITextField] = [:]

    /// The window being protected.
    private weak var protectedWindow: UIWindow?
    #endif

    // MARK: - Initialization

    /// Creates a new secure window manager.
    public init() {}

    #if canImport(UIKit)
    /// Creates a new secure window manager with a specified blur style.
    ///
    /// - Parameter blurStyle: The blur effect style for background protection.
    public convenience init(blurStyle: UIBlurEffect.Style) {
        self.init()
        self._blurStyle = blurStyle
    }
    #endif

    deinit {
        deactivate()
    }

    // MARK: - Activation

    /// Activates the secure window manager.
    ///
    /// Registers for app lifecycle notifications to manage the blur overlay.
    public func activate() {
        lock.lock()
        guard !isActive else {
            lock.unlock()
            return
        }
        isActive = true
        lock.unlock()

        #if canImport(UIKit) && !os(watchOS)
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleWillResignActive),
            name: UIApplication.willResignActiveNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleDidBecomeActive),
            name: UIApplication.didBecomeActiveNotification,
            object: nil
        )
        #endif

        logger.info("SecureWindowManager activated", module: Self.moduleName)
    }

    /// Deactivates the secure window manager.
    ///
    /// Removes all observers, removes blur overlays, and releases secured views.
    public func deactivate() {
        lock.lock()
        guard isActive else {
            lock.unlock()
            return
        }
        isActive = false
        lock.unlock()

        #if canImport(UIKit) && !os(watchOS)
        NotificationCenter.default.removeObserver(
            self,
            name: UIApplication.willResignActiveNotification,
            object: nil
        )
        NotificationCenter.default.removeObserver(
            self,
            name: UIApplication.didBecomeActiveNotification,
            object: nil
        )

        DispatchQueue.main.async { [weak self] in
            self?.removeBlurOverlay()
            self?.removeAllSecuredViews()
        }
        #endif

        logger.info("SecureWindowManager deactivated", module: Self.moduleName)
    }

    // MARK: - Screenshot Prevention

    #if canImport(UIKit)
    /// Protects a view from appearing in screenshots and screen recordings.
    ///
    /// This works by adding an invisible `UITextField` with `isSecureTextEntry`
    /// enabled as a subview. iOS treats secure text entry content as protected
    /// and blacks it out in screenshots and screen recordings.
    ///
    /// - Parameter view: The view to protect.
    public func secureView(_ view: UIView) {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }

            let viewId = ObjectIdentifier(view)

            self.lock.lock()
            if self.securedViews[viewId] != nil {
                self.lock.unlock()
                return // Already secured
            }
            self.lock.unlock()

            let secureField = UITextField()
            secureField.isSecureTextEntry = true
            secureField.isUserInteractionEnabled = false
            secureField.translatesAutoresizingMaskIntoConstraints = false
            secureField.alpha = 0.01 // Nearly invisible but active

            view.addSubview(secureField)
            view.sendSubviewToBack(secureField)

            NSLayoutConstraint.activate([
                secureField.leadingAnchor.constraint(equalTo: view.leadingAnchor),
                secureField.trailingAnchor.constraint(equalTo: view.trailingAnchor),
                secureField.topAnchor.constraint(equalTo: view.topAnchor),
                secureField.bottomAnchor.constraint(equalTo: view.bottomAnchor)
            ])

            self.lock.lock()
            self.securedViews[viewId] = secureField
            self.lock.unlock()

            self.logger.debug(
                "View secured against screen capture",
                module: Self.moduleName
            )
        }
    }

    /// Removes screenshot protection from a previously secured view.
    ///
    /// - Parameter view: The view to unsecure.
    public func unsecureView(_ view: UIView) {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }

            let viewId = ObjectIdentifier(view)

            self.lock.lock()
            guard let secureField = self.securedViews.removeValue(forKey: viewId) else {
                self.lock.unlock()
                return
            }
            self.lock.unlock()

            secureField.removeFromSuperview()

            self.logger.debug(
                "View unsecured from screen capture protection",
                module: Self.moduleName
            )
        }
    }

    /// Protects a window against screen capture.
    ///
    /// Applies the secure text field technique to the window's root view
    /// to protect the entire window content.
    ///
    /// - Parameter window: The window to protect.
    public func secureWindow(_ window: UIWindow) {
        lock.lock()
        protectedWindow = window
        lock.unlock()

        if let rootView = window.rootViewController?.view {
            secureView(rootView)
        }

        logger.info("Window secured against screen capture", module: Self.moduleName)
    }
    #endif

    // MARK: - Background Blur

    #if canImport(UIKit)
    /// Applies a blur overlay to the specified window.
    ///
    /// Called automatically when the app enters the background if
    /// ``enableBackgroundBlur`` is `true`.
    ///
    /// - Parameter window: The window to blur. Uses the protected window if not specified.
    public func applyBlurOverlay(to window: UIWindow? = nil) {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }

            self.lock.lock()
            let targetWindow = window ?? self.protectedWindow
            let style = self._blurStyle
            self.lock.unlock()

            guard let targetWindow else {
                self.logger.debug("No window to apply blur to", module: Self.moduleName)
                return
            }

            guard self.blurView == nil else { return } // Already blurred

            let blurEffect = UIBlurEffect(style: style)
            let blurView = UIVisualEffectView(effect: blurEffect)
            blurView.frame = targetWindow.bounds
            blurView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
            blurView.tag = 999_888_777 // Unique tag for identification
            targetWindow.addSubview(blurView)

            self.blurView = blurView

            self.lock.lock()
            self.isBlurActive = true
            self.lock.unlock()

            self.logger.debug("Blur overlay applied", module: Self.moduleName)
        }
    }

    /// Removes the blur overlay.
    ///
    /// Called automatically when the app returns to the foreground.
    public func removeBlurOverlay() {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }

            self.blurView?.removeFromSuperview()
            self.blurView = nil

            self.lock.lock()
            self.isBlurActive = false
            self.lock.unlock()

            self.logger.debug("Blur overlay removed", module: Self.moduleName)
        }
    }
    #endif

    // MARK: - Private

    #if canImport(UIKit)
    private func removeAllSecuredViews() {
        lock.lock()
        let views = securedViews
        securedViews.removeAll()
        lock.unlock()

        for (_, secureField) in views {
            secureField.removeFromSuperview()
        }
    }

    private func resolveProtectedWindow() -> UIWindow? {
        lock.lock()
        let window = protectedWindow
        lock.unlock()

        if let window { return window }

        // Fallback: find the key window
        let keyWindow: UIWindow?
        if #available(iOS 15.0, *) {
            keyWindow = UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .flatMap { $0.windows }
                .first { $0.isKeyWindow }
        } else {
            keyWindow = UIApplication.shared.windows.first { $0.isKeyWindow }
        }

        return keyWindow
    }
    #endif

    // MARK: - Notification Handlers

    @objc private func handleWillResignActive(_ notification: Notification) {
        guard enableBackgroundBlur else { return }

        #if canImport(UIKit)
        let window = resolveProtectedWindow()
        applyBlurOverlay(to: window)
        #endif

        logger.debug("App will resign active - blur applied", module: Self.moduleName)
    }

    @objc private func handleDidBecomeActive(_ notification: Notification) {
        #if canImport(UIKit)
        removeBlurOverlay()
        #endif

        logger.debug("App did become active - blur removed", module: Self.moduleName)
    }
}
