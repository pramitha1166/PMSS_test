// PMSS - PayMedia Mobile Security Suite
// PMSSDelegate.swift - Threat callback protocol
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation

/// Delegate protocol for receiving threat detection events and risk level updates from the PMSS SDK.
///
/// Implement this protocol to receive real-time notifications when the SDK detects
/// security threats or when the overall session risk level changes.
///
/// ```swift
/// class SecurityHandler: PMSSDelegate {
///     func pmss(_ suite: PMSS, didDetect event: ThreatEvent) {
///         print("Threat detected: \(event.threatClass) severity: \(event.severity)")
///     }
///
///     func pmss(_ suite: PMSS, didUpdateRiskLevel level: RiskLevel) {
///         if case .untrusted = level {
///             // Force logout or block sensitive operations
///         }
///     }
/// }
/// ```
///
/// - Important: Delegate methods are called on the main thread.
public protocol PMSSDelegate: AnyObject {
    /// Called when the SDK detects a security threat.
    ///
    /// This method is invoked for every threat event regardless of the action taken.
    /// The ``ThreatEvent/actionTaken`` property indicates whether the event was
    /// allowed, reported, blocked, or resulted in app termination.
    ///
    /// - Parameters:
    ///   - suite: The PMSS singleton instance.
    ///   - event: The detected threat event with full details.
    func pmss(_ suite: PMSS, didDetect event: ThreatEvent)

    /// Called when the session risk level changes.
    ///
    /// The risk level is a composite score derived from all active threat signals.
    /// Use this to adjust application behavior based on the current trust posture.
    ///
    /// - Parameters:
    ///   - suite: The PMSS singleton instance.
    ///   - level: The updated risk level.
    func pmss(_ suite: PMSS, didUpdateRiskLevel level: RiskLevel)
}
