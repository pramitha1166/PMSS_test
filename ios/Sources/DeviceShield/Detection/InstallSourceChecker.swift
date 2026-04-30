// PMSS - PayMedia Mobile Security Suite
// InstallSourceChecker.swift - App installation source verification
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core

/// Verifies the application's installation source for device trust scoring.
///
/// Determines whether the app was installed from the App Store, TestFlight,
/// enterprise distribution, or sideloaded. Sideloaded or unknown sources
/// indicate a compromised installation channel.
///
/// ## Scoring
///
/// | Source                        | Score |
/// |-------------------------------|-------|
/// | App Store                     | 100   |
/// | TestFlight / Enterprise       |  50   |
/// | Sideloaded / Unknown          |  20   |
///
/// ## Thread Safety
///
/// All methods are synchronous and thread-safe.
public final class InstallSourceChecker: Sendable {

    // MARK: - Initialization

    /// Creates a new install source checker.
    public init() {}

    // MARK: - Check

    /// Evaluates the app's installation source and produces a trust score.
    ///
    /// The check inspects the `appStoreReceiptURL` to determine the
    /// distribution channel. TestFlight receipts contain "sandboxReceipt"
    /// in their path.
    ///
    /// - Returns: An ``InstallSourceResult`` with the source and score.
    public func check() -> InstallSourceResult {
        let source = detectInstallSource()

        let score: Int
        let details: String

        switch source {
        case .appStore:
            score = 100
            details = "App installed from the App Store"
        case .testFlight:
            score = 50
            details = "App installed via TestFlight (sandbox receipt detected)"
        case .enterprise:
            score = 50
            details = "App distributed via enterprise provisioning"
        case .sideloaded:
            score = 20
            details = "App appears to be sideloaded or installed from an unknown source"
        case .unknown:
            score = 20
            details = "Unable to determine app installation source"
        }

        PMSSLogger.shared.debug(
            "Install source check: \(source.rawValue) -> score \(score)",
            module: "DeviceShield"
        )

        return InstallSourceResult(
            score: score,
            source: source,
            details: details
        )
    }

    // MARK: - Detection

    /// Determines the app's installation source from receipt and bundle metadata.
    private func detectInstallSource() -> InstallSource {
        guard let receiptURL = Bundle.main.appStoreReceiptURL else {
            return .unknown
        }

        let receiptPath = receiptURL.path

        // TestFlight builds have "sandboxReceipt" in the receipt path
        if receiptPath.contains("sandboxReceipt") {
            return .testFlight
        }

        // Check if the receipt file actually exists (App Store installs have a receipt)
        if FileManager.default.fileExists(atPath: receiptPath) {
            return .appStore
        }

        // Check for enterprise / ad-hoc provisioning
        if let provisioningPath = Bundle.main.path(forResource: "embedded", ofType: "mobileprovision") {
            if FileManager.default.fileExists(atPath: provisioningPath) {
                // embedded.mobileprovision exists -> enterprise or ad-hoc
                return .enterprise
            }
        }

        // No receipt and no provisioning profile -> likely sideloaded
        return .sideloaded
    }
}

// MARK: - Install Source Result

/// The result of an installation source verification.
public struct InstallSourceResult: Sendable {

    /// Trust score for the install source signal (0-100).
    public let score: Int

    /// The detected installation source.
    public let source: InstallSource

    /// Human-readable description of the assessment.
    public let details: String
}

// MARK: - Install Source

/// The detected application installation source.
public enum InstallSource: String, Sendable {
    /// Installed from the Apple App Store.
    case appStore

    /// Installed via TestFlight beta testing.
    case testFlight

    /// Distributed via enterprise provisioning profile.
    case enterprise

    /// Sideloaded without a recognized provisioning method.
    case sideloaded

    /// Installation source could not be determined.
    case unknown
}
