// PMSS - PayMedia Mobile Security Suite
// PMSSAction.swift - Policy response actions
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// Actions that the SDK can take in response to a detected threat.
///
/// Actions are determined by the ``PolicyEngine`` based on the active
/// policy configuration. Each threat event records the action that was taken
/// in ``ThreatEvent/actionTaken``.
public enum PMSSAction: String, Codable, CaseIterable, Sendable {
    /// Allow the operation to proceed. The event is still recorded for telemetry.
    case allow

    /// Report the event to the telemetry backend without blocking the operation.
    case report

    /// Warn the user about the detected threat via the delegate callback.
    case warn

    /// Block the current operation or restrict functionality.
    case block

    /// Terminate the application immediately. Reserved for critical threats.
    case kill
}
