// PMSS - PayMedia Mobile Security Suite
// PMSSModule.swift - Base module protocol
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// Protocol that all PMSS security modules must conform to.
///
/// Each module represents an independent security domain (e.g., AppShield, DeviceShield).
/// The ``PMSS`` singleton manages the lifecycle of registered modules through this protocol.
///
/// Modules are initialized once, started when the SDK activates, and receive
/// application lifecycle callbacks for foreground/background transitions.
///
/// ## Conformance Requirements
/// - Modules must be reference types (`AnyObject`).
/// - ``moduleType`` must return a unique ``PMSSModuleType`` value.
/// - ``initialize(config:)`` must be idempotent and safe to call multiple times.
/// - ``start()`` and ``stop()`` control active threat monitoring.
/// - Lifecycle callbacks are dispatched on the main thread.
public protocol PMSSModule: AnyObject {
    /// The type identifier for this module.
    var moduleType: PMSSModuleType { get }

    /// Initializes the module with the provided SDK configuration.
    ///
    /// Called once during SDK startup. Implementations should validate
    /// configuration and prepare internal state without starting active monitoring.
    ///
    /// - Parameter config: The SDK configuration.
    func initialize(config: PMSSConfig)

    /// Starts active threat monitoring.
    ///
    /// Called after ``initialize(config:)`` when the SDK is fully configured.
    /// Implementations should begin their detection loops and register observers.
    func start()

    /// Stops active threat monitoring.
    ///
    /// Called during SDK shutdown or when the module is disabled by policy.
    /// Implementations must release resources and stop all background work.
    func stop()

    /// Whether the module is actively monitoring for threats.
    var isRunning: Bool { get }

    /// Called when the application transitions to the active (foreground) state.
    ///
    /// Modules should resume any paused monitoring. Called on the main thread.
    func onAppDidBecomeActive()

    /// Called when the application is about to resign active state (enter background).
    ///
    /// Modules should pause non-essential monitoring. Called on the main thread.
    func onAppWillResignActive()

    /// Called when the application is about to terminate.
    ///
    /// Modules should persist any buffered state and release resources.
    /// Called on the main thread.
    func onAppWillTerminate()
}
