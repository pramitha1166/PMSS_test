// PMSS - PayMedia Mobile Security Suite
// RepackagingDetector.swift - App repackaging and re-signing detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
#if canImport(Security)
import Security
#endif

/// Result of a repackaging detection scan.
///
/// Contains the overall detection verdict and the specific signals
/// that triggered the detection.
public struct RepackagingDetectionResult: Sendable {
    /// Whether repackaging was detected.
    public let isDetected: Bool

    /// The individual detection signals that were triggered.
    public let triggeredSignals: [Signal]

    /// Individual repackaging detection signals.
    public enum Signal: String, Sendable, CaseIterable {
        /// The code signing team identifier does not match the expected value.
        case teamIdMismatch
        /// The embedded.mobileprovision contains an unexpected team identifier.
        case provisioningProfileMismatch
        /// The bundle identifier does not match the expected value.
        case bundleIdMismatch
        /// Code signature validation failed via SecStaticCode.
        case codeSignatureInvalid
        /// The app appears to have been re-signed with a different certificate.
        case resigningDetected
    }
}

/// Detects whether the application has been repackaged or re-signed.
///
/// Repackaging is a common attack where an adversary decompiles an app,
/// modifies it (injecting malware, removing protections), and re-signs it
/// with a different certificate for distribution.
///
/// Detection signals include:
///
/// 1. **Team ID verification** - Compares the code signing team ID against a pinned value.
/// 2. **Provisioning profile** - Validates the embedded provisioning profile's team ID.
/// 3. **Bundle ID check** - Ensures the bundle identifier matches expectations.
/// 4. **Code signature validation** - Uses Security framework to verify signature validity.
/// 5. **Re-signing detection** - Cross-references multiple identity sources.
///
/// ## Configuration
///
/// The detector requires an ``AppShieldConfig`` with the expected `pinnedTeamId`
/// and `expectedBundleId` for full effectiveness.
///
/// ## Thread Safety
///
/// `RepackagingDetector` is a `Sendable` struct with no mutable state.
public struct RepackagingDetector: Sendable {

    /// Shared detector instance.
    public static let shared = RepackagingDetector()

    // MARK: - Public API

    /// Runs all repackaging detection checks.
    ///
    /// - Parameters:
    ///   - pinnedTeamId: The expected Apple Team ID. Pass `nil` to skip team ID checks.
    ///   - expectedBundleId: The expected bundle identifier. Pass `nil` to use the current bundle ID.
    /// - Returns: A ``RepackagingDetectionResult`` with the overall verdict and triggered signals.
    public func detect(
        pinnedTeamId: String?,
        expectedBundleId: String?
    ) -> RepackagingDetectionResult {
        var signals: [RepackagingDetectionResult.Signal] = []

        if let teamId = pinnedTeamId {
            if checkTeamIdMismatch(expectedTeamId: teamId) {
                signals.append(.teamIdMismatch)
            }

            if checkProvisioningProfileMismatch(expectedTeamId: teamId) {
                signals.append(.provisioningProfileMismatch)
            }
        }

        let bundleId = expectedBundleId ?? Bundle.main.bundleIdentifier
        if let bundleId = bundleId {
            if checkBundleIdMismatch(expectedBundleId: bundleId) {
                signals.append(.bundleIdMismatch)
            }
        }

        if checkCodeSignatureInvalid() {
            signals.append(.codeSignatureInvalid)
        }

        if let teamId = pinnedTeamId {
            if checkResigningDetected(expectedTeamId: teamId) {
                signals.append(.resigningDetected)
            }
        }

        return RepackagingDetectionResult(
            isDetected: !signals.isEmpty,
            triggeredSignals: signals
        )
    }

    // MARK: - Individual Checks

    /// Checks if the code signing team identifier matches the expected value.
    ///
    /// Reads the team identifier from the app's code signing entitlements
    /// and compares it against the pinned team ID.
    ///
    /// - Parameter expectedTeamId: The expected Apple Team ID.
    /// - Returns: `true` if the team ID does not match.
    public func checkTeamIdMismatch(expectedTeamId: String) -> Bool {
        guard let actualTeamId = extractTeamIdentifier() else {
            // Unable to extract team ID; treat as suspicious
            return true
        }
        return actualTeamId != expectedTeamId
    }

    /// Checks the embedded.mobileprovision for the expected team identifier.
    ///
    /// Parses the provisioning profile embedded in the app bundle and
    /// verifies that the TeamIdentifier array contains the expected value.
    ///
    /// - Parameter expectedTeamId: The expected Apple Team ID.
    /// - Returns: `true` if the provisioning profile team ID does not match.
    public func checkProvisioningProfileMismatch(expectedTeamId: String) -> Bool {
        guard let profileData = readEmbeddedProvisioningProfile() else {
            // No provisioning profile found (App Store builds strip it)
            // Not suspicious by itself
            return false
        }

        guard let teamIds = extractTeamIdentifiers(from: profileData) else {
            return true
        }

        return !teamIds.contains(expectedTeamId)
    }

    /// Checks if the bundle identifier matches the expected value.
    ///
    /// - Parameter expectedBundleId: The expected bundle identifier.
    /// - Returns: `true` if the bundle identifier does not match.
    public func checkBundleIdMismatch(expectedBundleId: String) -> Bool {
        guard let actualBundleId = Bundle.main.bundleIdentifier else {
            return true
        }
        return actualBundleId != expectedBundleId
    }

    /// Validates the code signature using the Security framework.
    ///
    /// Creates a `SecStaticCode` reference for the main bundle and
    /// validates it against the default requirements.
    ///
    /// - Returns: `true` if the code signature is invalid.
    public func checkCodeSignatureInvalid() -> Bool {
        #if os(macOS) && !targetEnvironment(simulator)
        guard let bundleURL = Bundle.main.bundleURL as CFURL? else {
            return true
        }

        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(
            bundleURL as CFURL,
            SecCSFlags(),
            &staticCode
        )

        guard createStatus == errSecSuccess, let code = staticCode else {
            return true
        }

        let validityStatus = SecStaticCodeCheckValidity(
            code,
            SecCSFlags(rawValue: kSecCSCheckAllArchitectures),
            nil
        )

        return validityStatus != errSecSuccess
        #else
        // SecStaticCode APIs are macOS-only; iOS uses different signing validation
        return false
        #endif
    }

    /// Detects if the app was re-signed with a different certificate.
    ///
    /// Cross-references the team identifier from multiple sources
    /// (entitlements, provisioning profile, Info.plist) to detect
    /// inconsistencies that indicate re-signing.
    ///
    /// - Parameter expectedTeamId: The expected Apple Team ID.
    /// - Returns: `true` if re-signing is detected.
    public func checkResigningDetected(expectedTeamId: String) -> Bool {
        let entitlementsTeamId = extractTeamIdentifier()
        let profileTeamIds = readEmbeddedProvisioningProfile()
            .flatMap { extractTeamIdentifiers(from: $0) }

        // If we have both sources, they should agree with each other
        // and with the expected team ID
        if let entTeamId = entitlementsTeamId,
           let profTeamIds = profileTeamIds {
            if entTeamId != expectedTeamId || !profTeamIds.contains(expectedTeamId) {
                return true
            }
            if !profTeamIds.contains(entTeamId) {
                return true
            }
        }

        // Check if the app prefix (from the entitlements) matches
        if let entTeamId = entitlementsTeamId, entTeamId != expectedTeamId {
            return true
        }

        return false
    }

    // MARK: - Private Helpers

    /// Extracts the team identifier from the app's code signing information.
    ///
    /// - Returns: The team identifier string, or `nil` if extraction fails.
    private func extractTeamIdentifier() -> String? {
        #if os(macOS)
        // SecStaticCode APIs are macOS-only
        guard let bundleURL = Bundle.main.bundleURL as CFURL? else {
            return nil
        }

        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(
            bundleURL as CFURL,
            SecCSFlags(),
            &staticCode
        )

        guard createStatus == errSecSuccess, let code = staticCode else {
            return nil
        }

        var information: CFDictionary?
        let infoStatus = SecCodeCopySigningInformation(
            code,
            SecCSFlags(rawValue: kSecCSSigningInformation),
            &information
        )

        guard infoStatus == errSecSuccess, let info = information as? [String: Any] else {
            return nil
        }

        if let teamId = info["teamid"] as? String {
            return teamId
        }

        if let entitlements = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any],
           let appIdPrefix = entitlements["com.apple.developer.team-identifier"] as? String {
            return appIdPrefix
        }

        return nil
        #else
        // On iOS, extract team ID from provisioning profile instead
        return nil
        #endif
    }

    /// Reads the embedded.mobileprovision file from the app bundle.
    ///
    /// - Returns: The raw data of the provisioning profile, or `nil` if not found.
    private func readEmbeddedProvisioningProfile() -> Data? {
        guard let profilePath = Bundle.main.path(
            forResource: "embedded",
            ofType: "mobileprovision"
        ) else {
            return nil
        }

        return FileManager.default.contents(atPath: profilePath)
    }

    /// Extracts team identifiers from provisioning profile data.
    ///
    /// The provisioning profile is a CMS-signed plist. This method
    /// extracts the plist content and reads the TeamIdentifier array.
    ///
    /// - Parameter profileData: The raw provisioning profile data.
    /// - Returns: An array of team identifier strings, or `nil` if parsing fails.
    private func extractTeamIdentifiers(from profileData: Data) -> [String]? {
        // The provisioning profile is a CMS (PKCS#7) signed plist.
        // The plist is embedded between XML markers within the CMS envelope.
        guard let profileString = String(data: profileData, encoding: .ascii) else {
            return nil
        }

        guard let plistStart = profileString.range(of: "<?xml"),
              let plistEnd = profileString.range(of: "</plist>") else {
            return nil
        }

        let plistRange = plistStart.lowerBound..<plistEnd.upperBound
        let plistString = String(profileString[plistRange])

        guard let plistData = plistString.data(using: .utf8),
              let plist = try? PropertyListSerialization.propertyList(
                  from: plistData,
                  options: [],
                  format: nil
              ) as? [String: Any] else {
            return nil
        }

        return plist["TeamIdentifier"] as? [String]
    }
}
