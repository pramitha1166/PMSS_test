// PMSS - PayMedia Mobile Security Suite
// DeviceFingerprint.swift - Stable device identification
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CryptoKit
#if canImport(UIKit)
import UIKit
#endif

/// Generates a stable, privacy-respecting device fingerprint.
///
/// The fingerprint is derived from a combination of device attributes:
/// - `identifierForVendor` (UIDevice)
/// - Device model identifier
/// - System name and version
///
/// These signals are combined with an app-specific salt and hashed using
/// SHA-256 to produce a deterministic, non-reversible identifier.
///
/// The fingerprint persists across app launches but changes if the app is
/// uninstalled and reinstalled (due to `identifierForVendor` reset).
///
/// ## Thread Safety
///
/// This actor provides thread-safe access to the device fingerprint,
/// caching the result after first computation.
public actor DeviceFingerprint {

    // MARK: - Singleton

    /// Shared device fingerprint generator.
    public static let shared = DeviceFingerprint()

    // MARK: - Properties

    /// Cached fingerprint hash. Computed once and reused.
    private var cachedFingerprint: String?

    /// Application-specific salt for fingerprint derivation.
    /// This ensures fingerprints differ between applications even on the same device.
    private var appSalt: String = "com.paymedia.pmss.device.salt.v1"

    // MARK: - Initialization

    private init() {}

    // MARK: - Public API

    /// Configures the app-specific salt for fingerprint generation.
    ///
    /// Call this before the first call to ``fingerprint()`` to customize
    /// the salt. Changing the salt invalidates any cached fingerprint.
    ///
    /// - Parameter salt: An application-specific salt string.
    public func configure(appSalt salt: String) {
        self.appSalt = salt
        self.cachedFingerprint = nil
    }

    /// Returns the stable device fingerprint as a SHA-256 hex string.
    ///
    /// The fingerprint is computed on first call and cached for subsequent use.
    ///
    /// - Returns: A 64-character lowercase hex string.
    public func fingerprint() -> String {
        if let cached = cachedFingerprint {
            return cached
        }

        let components = collectComponents()
        let combined = components.joined(separator: "|")
        let salted = "\(appSalt):\(combined)"

        guard let data = salted.data(using: .utf8) else {
            PMSSLogger.shared.error("Failed to encode fingerprint data", module: "DeviceFingerprint")
            return "unknown"
        }

        let hash = SHA256.hash(data: data)
        let result = hash.map { String(format: "%02x", $0) }.joined()

        cachedFingerprint = result
        PMSSLogger.shared.debug("Device fingerprint computed", module: "DeviceFingerprint")
        return result
    }

    /// Generates a session-specific hash.
    ///
    /// Each call produces a unique session identifier derived from the
    /// device fingerprint and the current timestamp.
    ///
    /// - Returns: A 64-character lowercase hex string for the session.
    public func sessionHash() -> String {
        let deviceFP = fingerprint()
        let sessionSeed = "\(deviceFP):\(Date().timeIntervalSince1970):\(UUID().uuidString)"

        guard let data = sessionSeed.data(using: .utf8) else {
            return UUID().uuidString
        }

        let hash = SHA256.hash(data: data)
        return hash.map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Component Collection

    private func collectComponents() -> [String] {
        var components: [String] = []

        #if canImport(UIKit) && !targetEnvironment(simulator)
        // identifierForVendor
        if let vendorId = UIDevice.current.identifierForVendor?.uuidString {
            components.append(vendorId)
        }

        // Device model
        components.append(UIDevice.current.model)

        // System name
        components.append(UIDevice.current.systemName)

        // System version
        components.append(UIDevice.current.systemVersion)
        #endif

        // Machine hardware identifier (e.g., "iPhone14,2")
        components.append(machineIdentifier())

        // Process info as fallback
        let processInfo = ProcessInfo.processInfo
        components.append(processInfo.hostName)
        components.append("\(processInfo.processorCount)")

        return components
    }

    /// Retrieves the hardware model identifier via sysctl.
    private func machineIdentifier() -> String {
        var systemInfo = utsname()
        uname(&systemInfo)

        let machineMirror = Mirror(reflecting: systemInfo.machine)
        let identifier = machineMirror.children.reduce("") { identifier, element in
            guard let value = element.value as? Int8, value != 0 else {
                return identifier
            }
            return identifier + String(UnicodeScalar(UInt8(value)))
        }

        return identifier
    }
}
