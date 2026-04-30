// PMSS - PayMedia Mobile Security Suite
// ScreenLockChecker.swift - Device lock configuration assessment
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import LocalAuthentication
import Core

/// Assesses the device's screen lock configuration for trust scoring.
///
/// Uses `LAContext` to determine whether the device has a passcode
/// and/or biometric authentication configured. Stronger authentication
/// mechanisms result in higher trust scores.
///
/// ## Scoring
///
/// | Configuration            | Score |
/// |--------------------------|-------|
/// | Biometric + Passcode     | 100   |
/// | Passcode only            |  70   |
/// | No lock configured       |   0   |
///
/// ## Thread Safety
///
/// Each call creates a fresh `LAContext`, making the checker thread-safe.
public final class ScreenLockChecker: Sendable {

    // MARK: - Initialization

    /// Creates a new screen lock checker.
    public init() {}

    // MARK: - Check

    /// Evaluates the device's lock configuration and produces a trust score.
    ///
    /// Uses `LAContext.canEvaluatePolicy` to check for passcode and biometric
    /// authentication availability.
    ///
    /// - Returns: A ``ScreenLockResult`` with the assessment.
    public func check() -> ScreenLockResult {
        let context = LAContext()
        var error: NSError?

        // Check biometric availability (Face ID / Touch ID)
        let hasBiometric = context.canEvaluatePolicy(
            .deviceOwnerAuthenticationWithBiometrics,
            error: &error
        )

        // Check passcode availability (includes biometric devices)
        var passcodeError: NSError?
        let hasPasscode = context.canEvaluatePolicy(
            .deviceOwnerAuthentication,
            error: &passcodeError
        )

        let score: Int
        let details: String

        if hasBiometric && hasPasscode {
            score = 100
            let biometricType: String
            switch context.biometryType {
            case .faceID:
                biometricType = "Face ID"
            case .touchID:
                biometricType = "Touch ID"
            case .opticID:
                biometricType = "Optic ID"
            @unknown default:
                biometricType = "biometric"
            }
            details = "\(biometricType) and passcode are configured"
        } else if hasPasscode {
            score = 70
            details = "Passcode is configured (no biometric authentication)"
        } else {
            score = 0
            details = "No screen lock configured - device is unprotected"
        }

        PMSSLogger.shared.debug(
            "Screen lock check: biometric=\(hasBiometric), passcode=\(hasPasscode) -> score \(score)",
            module: "DeviceShield"
        )

        return ScreenLockResult(
            score: score,
            hasBiometric: hasBiometric,
            hasPasscode: hasPasscode,
            details: details
        )
    }
}

// MARK: - Screen Lock Result

/// The result of a screen lock configuration assessment.
public struct ScreenLockResult: Sendable {

    /// Trust score for the screen lock signal (0-100).
    public let score: Int

    /// Whether biometric authentication (Face ID / Touch ID) is available.
    public let hasBiometric: Bool

    /// Whether a passcode is configured on the device.
    public let hasPasscode: Bool

    /// Human-readable description of the assessment.
    public let details: String
}
