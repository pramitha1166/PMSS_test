// PMSS - PayMedia Mobile Security Suite
// IntegrityChecker.swift - App integrity and environment verification
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CommonCrypto
#if canImport(UIKit)
import UIKit
#endif
#if canImport(Darwin)
import Darwin
#endif
#if canImport(MachO)
import MachO
#endif

/// Result of an integrity check.
public struct IntegrityResult: Sendable {
    /// Whether the integrity check passed.
    public let passed: Bool

    /// Human-readable reason if the check failed, `nil` if passed.
    public let reason: String?

    /// Threat classes detected during the check. Empty if passed.
    public let detectedThreats: [ThreatClass]

    /// Creates a passing result.
    public static let success = IntegrityResult(passed: true, reason: nil, detectedThreats: [])

    /// Creates a failing result.
    ///
    /// - Parameters:
    ///   - reason: Human-readable failure description.
    ///   - threats: Threat classes detected.
    /// - Returns: A failing `IntegrityResult`.
    public static func failure(reason: String, threats: [ThreatClass]) -> IntegrityResult {
        IntegrityResult(passed: false, reason: reason, detectedThreats: threats)
    }
}

/// Validates application and environment integrity.
///
/// `IntegrityChecker` performs a series of checks to detect tampering,
/// jailbreaking, hooking frameworks, and debugger attachment:
///
/// - **Code signing**: Validates the app's code signing identity against a pinned Team ID.
/// - **Hooking frameworks**: Checks for MobileSubstrate, Cydia Substrate, cynject, and similar tools.
/// - **Jailbreak indicators**: Detects common jailbreak artifacts (Cydia, Sileo, suspicious paths).
/// - **Debugger detection**: Checks for attached debuggers via `sysctl`.
///
/// ## Usage
///
/// ```swift
/// let result = await IntegrityChecker.shared.performFullCheck(pinnedTeamId: "ABCDE12345")
/// if !result.passed {
///     print("Integrity violation: \(result.reason ?? "unknown")")
/// }
/// ```
public actor IntegrityChecker {

    // MARK: - Singleton

    /// Shared integrity checker instance.
    public static let shared = IntegrityChecker()

    // MARK: - Initialization

    private init() {}

    // MARK: - Full Check

    /// Performs all integrity checks and returns a composite result.
    ///
    /// - Parameter pinnedTeamId: The expected Apple Developer Team ID for code signing validation.
    ///   Pass `nil` to skip code signing verification.
    /// - Returns: An ``IntegrityResult`` summarizing all checks.
    public func performFullCheck(pinnedTeamId: String? = nil) -> IntegrityResult {
        var allThreats: [ThreatClass] = []
        var reasons: [String] = []

        // Code signing check
        if let teamId = pinnedTeamId {
            let sigResult = checkCodeSigning(expectedTeamId: teamId)
            if !sigResult.passed {
                allThreats.append(contentsOf: sigResult.detectedThreats)
                reasons.append(sigResult.reason ?? "Code signing mismatch")
            }
        }

        // Hooking framework check
        let hookResult = checkForHookingFrameworks()
        if !hookResult.passed {
            allThreats.append(contentsOf: hookResult.detectedThreats)
            reasons.append(hookResult.reason ?? "Hooking framework detected")
        }

        // Jailbreak check
        let jbResult = checkForJailbreak()
        if !jbResult.passed {
            allThreats.append(contentsOf: jbResult.detectedThreats)
            reasons.append(jbResult.reason ?? "Jailbreak detected")
        }

        // Debugger check
        let debugResult = checkForDebugger()
        if !debugResult.passed {
            allThreats.append(contentsOf: debugResult.detectedThreats)
            reasons.append(debugResult.reason ?? "Debugger detected")
        }

        if allThreats.isEmpty {
            PMSSLogger.shared.info("All integrity checks passed", module: "IntegrityChecker")
            return .success
        }

        let combinedReason = reasons.joined(separator: "; ")
        PMSSLogger.shared.warning("Integrity violations: \(combinedReason)", module: "IntegrityChecker")
        return .failure(reason: combinedReason, threats: allThreats)
    }

    // MARK: - Individual Checks

    /// Validates the app's code signing identity.
    ///
    /// - Parameter expectedTeamId: The expected Apple Developer Team ID.
    /// - Returns: An ``IntegrityResult``.
    public func checkCodeSigning(expectedTeamId: String) -> IntegrityResult {
        guard let embeddedProfile = readEmbeddedProfile() else {
            PMSSLogger.shared.debug(
                "No embedded.mobileprovision found (expected in simulator)",
                module: "IntegrityChecker"
            )
            // In simulator or development, provisioning profile may not exist
            #if targetEnvironment(simulator)
            return .success
            #else
            return .failure(
                reason: "Missing embedded provisioning profile",
                threats: [.appSignatureMismatch]
            )
            #endif
        }

        if !embeddedProfile.contains(expectedTeamId) {
            return .failure(
                reason: "Team ID mismatch in provisioning profile",
                threats: [.appSignatureMismatch]
            )
        }

        return .success
    }

    /// Checks for the presence of known hooking frameworks.
    ///
    /// Detects MobileSubstrate, Cydia Substrate, cynject, Frida, and similar tools.
    ///
    /// - Returns: An ``IntegrityResult``.
    public func checkForHookingFrameworks() -> IntegrityResult {
        var detected: [ThreatClass] = []
        var reasons: [String] = []

        // Check for loaded dylibs associated with hooking frameworks
        let suspiciousLibraries = [
            "MobileSubstrate",
            "CydiaSubstrate",
            "SubstrateLoader",
            "cynject",
            "libcycript",
            "FridaGadget",
            "frida-agent",
            "libfrida"
        ]

        let imageCount = _dyld_image_count()
        for i in 0..<imageCount {
            guard let imageName = _dyld_get_image_name(i) else { continue }
            let name = String(cString: imageName)

            for suspicious in suspiciousLibraries {
                if name.localizedCaseInsensitiveContains(suspicious) {
                    if suspicious.lowercased().contains("frida") {
                        detected.append(.fridaDetected)
                        reasons.append("Frida framework detected: \(suspicious)")
                    } else {
                        detected.append(.processInjection)
                        reasons.append("Hooking framework detected: \(suspicious)")
                    }
                }
            }
        }

        // Check for Frida's default port
        if checkPortOpen(port: 27042) {
            detected.append(.fridaDetected)
            reasons.append("Frida default port 27042 is open")
        }

        if detected.isEmpty {
            return .success
        }

        return .failure(
            reason: reasons.joined(separator: "; "),
            threats: detected
        )
    }

    /// Checks for jailbreak indicators.
    ///
    /// - Returns: An ``IntegrityResult``.
    public func checkForJailbreak() -> IntegrityResult {
        var reasons: [String] = []

        // Check for common jailbreak artifacts
        let jailbreakPaths = [
            "/Applications/Cydia.app",
            "/Applications/Sileo.app",
            "/Applications/Zebra.app",
            "/Library/MobileSubstrate/MobileSubstrate.dylib",
            "/usr/sbin/sshd",
            "/usr/bin/sshd",
            "/usr/libexec/sftp-server",
            "/etc/apt",
            "/private/var/lib/apt/",
            "/private/var/lib/cydia",
            "/private/var/stash",
            "/var/lib/dpkg/info",
            "/bin/bash",
            "/bin/sh",
            "/usr/bin/ssh"
        ]

        for path in jailbreakPaths {
            if FileManager.default.fileExists(atPath: path) {
                reasons.append("Jailbreak artifact found: \(path)")
            }
        }

        // Check if the app can write to locations it should not be able to
        let testPath = "/private/jailbreaktest_\(UUID().uuidString)"
        if FileManager.default.createFile(atPath: testPath, contents: Data(), attributes: nil) {
            try? FileManager.default.removeItem(atPath: testPath)
            reasons.append("Writable to restricted location: /private/")
        }

        // Check for fork() availability (typically restricted on non-jailbroken devices)
        // This is done indirectly by checking sandbox integrity

        // Check for URL schemes of jailbreak apps
        #if canImport(UIKit)
        let jailbreakSchemes = ["cydia://", "sileo://", "zbra://"]
        for scheme in jailbreakSchemes {
            if let url = URL(string: scheme), UIApplication.shared.canOpenURL(url) {
                reasons.append("Jailbreak app URL scheme available: \(scheme)")
            }
        }
        #endif

        if reasons.isEmpty {
            return .success
        }

        return .failure(
            reason: reasons.joined(separator: "; "),
            threats: [.jailbreakDetected]
        )
    }

    /// Checks whether a debugger is attached to the process.
    ///
    /// - Returns: An ``IntegrityResult``.
    public func checkForDebugger() -> IntegrityResult {
        // Use sysctl to check for P_TRACED flag
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]

        let result = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)
        guard result == 0 else {
            PMSSLogger.shared.warning("sysctl call failed", module: "IntegrityChecker")
            return .success // Cannot determine, assume OK
        }

        let isDebugged = (info.kp_proc.p_flag & P_TRACED) != 0
        if isDebugged {
            return .failure(
                reason: "Debugger is attached to the process",
                threats: [.debuggerAttached]
            )
        }

        return .success
    }

    // MARK: - App Hash (Server-Side Verification)

    /// Cached app hash — computed once per process lifetime since it cannot change.
    private var cachedAppHash: String?

    /// Generates a composite SHA-256 hash that uniquely identifies this IPA release.
    ///
    /// **Deterministic**: Same IPA on any device = same hash. Different IPA = different hash.
    /// All components are build-time artifacts — nothing device-specific or install-time.
    ///
    /// Components:
    /// 1. **Bundle ID** — app identity
    /// 2. **Bundle version** — `CFBundleVersion` (build number)
    /// 3. **Short version** — `CFBundleShortVersionString` (marketing version)
    /// 4. **Executable hash** — SHA-256 of the main binary bytes
    /// 5. **Signing certificate hash** — SHA-256 of embedded.mobileprovision
    /// 6. **Platform tag** — "ios" constant
    ///
    /// The result is cached for the lifetime of the process.
    ///
    /// - Returns: A 64-character lowercase hex SHA-256 string, or `nil` if a
    ///   critical component (executable or cert) could not be read.
    public func getAppHash() -> String? {
        if let cached = cachedAppHash { return cached }

        var components: [String] = []

        // 1. Bundle identifier
        guard let bundleId = Bundle.main.bundleIdentifier else {
            PMSSLogger.shared.error("Cannot read bundle identifier", module: "IntegrityChecker")
            return nil
        }
        components.append("bundle:\(bundleId)")

        // 2. Bundle version (CFBundleVersion — build number, changes every release)
        let bundleVersion = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "0"
        components.append("version:\(bundleVersion)")

        // 3. Short version string (CFBundleShortVersionString — e.g. "2.1.0")
        let shortVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0"
        components.append("short:\(shortVersion)")

        // 4. Main executable SHA-256 (build-deterministic — same IPA = same binary)
        guard let execPath = Bundle.main.executablePath,
              let execData = try? Data(contentsOf: URL(fileURLWithPath: execPath), options: .mappedIfSafe) else {
            PMSSLogger.shared.error("Cannot read executable binary", module: "IntegrityChecker")
            return nil
        }
        components.append("exec:\(sha256Hex(execData))")

        // 5. Signing certificate hash (embedded.mobileprovision — build-deterministic)
        //    On simulator this file doesn't exist, which is expected.
        let certHash: String
        if let provPath = Bundle.main.path(forResource: "embedded", ofType: "mobileprovision"),
           let data = FileManager.default.contents(atPath: provPath) {
            certHash = sha256Hex(data)
        } else {
            #if targetEnvironment(simulator)
            certHash = "simulator"
            #else
            PMSSLogger.shared.error("Cannot read embedded.mobileprovision", module: "IntegrityChecker")
            return nil
            #endif
        }
        components.append("cert:\(certHash)")

        // 6. Platform tag (constant — distinguishes iOS hash from Android hash)
        components.append("platform:ios")

        // Combine and hash
        let combined = components.joined(separator: "|")
        guard let data = combined.data(using: .utf8) else { return nil }
        let hash = sha256Hex(data)
        cachedAppHash = hash
        return hash
    }

    // MARK: - Private Helpers

    /// Computes SHA-256 of data and returns lowercase hex string.
    private func sha256Hex(_ data: Data) -> String {
        var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { ptr in
            _ = CC_SHA256(ptr.baseAddress, CC_LONG(data.count), &hash)
        }
        return hash.map { String(format: "%02x", $0) }.joined()
    }

    /// Reads the embedded.mobileprovision file content.
    private func readEmbeddedProfile() -> String? {
        guard let profilePath = Bundle.main.path(forResource: "embedded", ofType: "mobileprovision"),
              let profileData = FileManager.default.contents(atPath: profilePath),
              let profileString = String(data: profileData, encoding: .ascii) else {
            return nil
        }
        return profileString
    }

    /// Checks if a TCP port is open on localhost.
    private func checkPortOpen(port: UInt16) -> Bool {
        let socketFD = socket(AF_INET, SOCK_STREAM, 0)
        guard socketFD >= 0 else { return false }
        defer { close(socketFD) }

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")

        let addrSize = socklen_t(MemoryLayout<sockaddr_in>.size)
        let result = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(socketFD, sockPtr, addrSize)
            }
        }

        return result == 0
    }
}
