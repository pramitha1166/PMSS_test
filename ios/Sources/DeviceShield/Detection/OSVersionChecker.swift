// PMSS - PayMedia Mobile Security Suite
// OSVersionChecker.swift - OS version currency assessment
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core

/// Assesses the iOS version currency for device trust scoring.
///
/// The score reflects how current the device's operating system is relative
/// to the latest known major version. Running an outdated OS exposes the
/// device to known vulnerabilities.
///
/// ## Scoring
///
/// | Condition             | Score |
/// |-----------------------|-------|
/// | Latest major version  | 100   |
/// | 1 version behind      |  80   |
/// | 2 versions behind     |  50   |
/// | 3+ versions behind    |  20   |
///
/// ## Thread Safety
///
/// All methods are synchronous and thread-safe. The checker holds no mutable state.
public final class OSVersionChecker: Sendable {

    // MARK: - Constants

    /// The latest known iOS major version.
    ///
    /// This value should be updated with each major iOS release.
    /// As of the current SDK build, iOS 18 is the latest.
    private let latestKnownMajorVersion: Int

    // MARK: - Initialization

    /// Creates a new OS version checker.
    ///
    /// - Parameter latestKnownMajorVersion: The latest known iOS major version. Defaults to 18.
    public init(latestKnownMajorVersion: Int = 18) {
        self.latestKnownMajorVersion = latestKnownMajorVersion
    }

    // MARK: - Check

    /// Evaluates the current iOS version and produces a trust score.
    ///
    /// - Returns: An ``OSVersionResult`` with the score and version details.
    public func check() -> OSVersionResult {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        let majorVersion = version.majorVersion

        let versionsBehind = latestKnownMajorVersion - majorVersion

        let score: Int
        let details: String

        switch versionsBehind {
        case ...0:
            // Current or newer than known (beta/future)
            score = 100
            details = "iOS \(majorVersion) is the latest known version"
        case 1:
            score = 80
            details = "iOS \(majorVersion) is 1 major version behind (latest: \(latestKnownMajorVersion))"
        case 2:
            score = 50
            details = "iOS \(majorVersion) is 2 major versions behind (latest: \(latestKnownMajorVersion))"
        default:
            score = 20
            details = "iOS \(majorVersion) is \(versionsBehind) major versions behind (latest: \(latestKnownMajorVersion))"
        }

        PMSSLogger.shared.debug(
            "OS version check: iOS \(version.majorVersion).\(version.minorVersion).\(version.patchVersion) -> score \(score)",
            module: "DeviceShield"
        )

        return OSVersionResult(
            score: score,
            currentVersion: version,
            details: details
        )
    }
}

// MARK: - OS Version Result

/// The result of an OS version currency assessment.
public struct OSVersionResult: Sendable {

    /// Trust score for the OS version signal (0-100).
    public let score: Int

    /// The current operating system version.
    public let currentVersion: OperatingSystemVersion

    /// Human-readable description of the assessment.
    public let details: String

    /// Formatted version string (e.g., "17.4.1").
    public var versionString: String {
        "\(currentVersion.majorVersion).\(currentVersion.minorVersion).\(currentVersion.patchVersion)"
    }
}
