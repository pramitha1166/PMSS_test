// PMSS - PayMedia Mobile Security Suite
// JailbreakDetector.swift - Multi-signal jailbreak detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core
#if canImport(UIKit)
import UIKit
#endif
#if canImport(Darwin)
import Darwin
#endif
#if canImport(MachO)
import MachO
#endif

/// Multi-signal jailbreak detection for iOS devices.
///
/// Employs multiple detection strategies to identify jailbroken devices
/// with score-based confidence accumulation. Each positive signal increases
/// the confidence that the device has been compromised.
///
/// ## Detection Signals
///
/// 1. **File existence**: Known jailbreak artifacts (Cydia, sshd, bash, apt, etc.)
/// 2. **URL scheme**: `cydia://` accessibility
/// 3. **Sandbox violation**: Attempt to write outside the sandbox
/// 4. **Dynamic library injection**: Substrate, Substitute, libhooker detection
/// 5. **Fork detection**: Process forking (restricted on stock iOS)
/// 6. **Suspicious symlinks**: Non-standard symlinks in system directories
/// 7. **fstab modifications**: `/etc/fstab` content tampering
/// 8. **Package managers**: Sileo, Zebra, Installer5 presence
///
/// ## Thread Safety
///
/// All detection methods are synchronous and thread-safe. The detector
/// holds no mutable state.
public final class JailbreakDetector: Sendable {

    // MARK: - Constants

    /// Known jailbreak-related file paths to check.
    private static let jailbreakPaths: [String] = [
        "/Applications/Cydia.app",
        "/Applications/Sileo.app",
        "/Applications/Zebra.app",
        "/Applications/Installer.app",
        "/usr/sbin/sshd",
        "/bin/bash",
        "/usr/bin/ssh",
        "/etc/apt",
        "/private/var/lib/apt",
        "/private/var/stash",
        "/usr/bin/cycript",
        "/usr/local/bin/cycript",
        "/usr/lib/libcycript.dylib",
        "/var/cache/apt",
        "/var/lib/cydia",
        "/var/log/syslog",
        "/bin/sh",
        "/usr/libexec/sftp-server",
        "/usr/bin/sshd",
        "/usr/sbin/frida-server",
        "/usr/bin/frida-server",
        "/usr/local/bin/frida-server",
        "/private/var/lib/dpkg",
        "/private/var/lib/dpkg/info",
        "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/Library/MobileSubstrate/DynamicLibraries",
        "/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist",
        "/private/var/tmp/cydia.log"
    ]

    /// Known jailbreak-related URL schemes.
    private static let jailbreakURLSchemes: [String] = [
        "cydia://",
        "sileo://",
        "zbra://",
        "filza://"
    ]

    /// Suspicious dynamic library name fragments indicating injection.
    private static let suspiciousDylibFragments: [String] = [
        "MobileSubstrate",
        "libsubstitute",
        "libhooker",
        "SubstrateLoader",
        "SubstrateInserter",
        "SubstrateBootstrap",
        "TweakInject",
        "CydiaSubstrate",
        "cynject",
        "libcycript",
        "SSLKillSwitch",
        "FridaGadget",
        "frida-agent",
        "zzzzLiberty",
        "Choicy",
        "Shadow",
        "A-Bypass"
    ]

    /// Symlinks commonly created by jailbreaks.
    private static let suspiciousSymlinks: [String] = [
        "/Library/Ringtones",
        "/Library/Wallpaper",
        "/usr/arm-apple-darwin9",
        "/usr/include",
        "/usr/libexec",
        "/usr/share"
    ]

    // MARK: - Initialization

    /// Creates a new jailbreak detector instance.
    public init() {}

    // MARK: - Detection

    /// Runs all jailbreak detection checks and returns a composite result.
    ///
    /// Each check contributes a weighted signal to the final confidence score.
    /// A device is considered jailbroken if the confidence exceeds 0.0 (any signal found).
    ///
    /// - Returns: A ``JailbreakDetectionResult`` with the assessment.
    public func detect() -> JailbreakDetectionResult {
        var signals: [JailbreakSignal] = []
        var totalWeight: Double = 0.0

        // 1. File existence checks (high signal strength)
        let fileSignals = checkFileExistence()
        signals.append(contentsOf: fileSignals)
        totalWeight += fileSignals.reduce(0) { $0 + $1.weight }

        // 2. URL scheme checks
        let urlSignals = checkURLSchemes()
        signals.append(contentsOf: urlSignals)
        totalWeight += urlSignals.reduce(0) { $0 + $1.weight }

        // 3. Sandbox violation
        if let sandboxSignal = checkSandboxViolation() {
            signals.append(sandboxSignal)
            totalWeight += sandboxSignal.weight
        }

        // 4. Dynamic library injection
        let dylibSignals = checkDynamicLibraries()
        signals.append(contentsOf: dylibSignals)
        totalWeight += dylibSignals.reduce(0) { $0 + $1.weight }

        // 5. Fork detection
        if let forkSignal = checkForkAbility() {
            signals.append(forkSignal)
            totalWeight += forkSignal.weight
        }

        // 6. Suspicious symlinks
        let symlinkSignals = checkSuspiciousSymlinks()
        signals.append(contentsOf: symlinkSignals)
        totalWeight += symlinkSignals.reduce(0) { $0 + $1.weight }

        // 7. fstab modifications
        if let fstabSignal = checkFstabModification() {
            signals.append(fstabSignal)
            totalWeight += fstabSignal.weight
        }

        // 8. Package manager artifacts
        let pkgSignals = checkPackageManagers()
        signals.append(contentsOf: pkgSignals)
        totalWeight += pkgSignals.reduce(0) { $0 + $1.weight }

        // 9. Native C syscall probe (bypass-resistant)
        // Uses inline ARM64 assembly (svc #0x80) to bypass all userspace hooks
        let nativeProbe = NativeJailbreakProbe()
        let nativeSignals = nativeProbe.probe()
        signals.append(contentsOf: nativeSignals)
        totalWeight += nativeSignals.reduce(0) { $0 + $1.weight }

        // Compute confidence: ratio of detected weight to maximum possible weight
        // Maximum possible weight is a theoretical maximum if every check fires.
        let maxPossibleWeight: Double = 10.0
        let confidence = min(1.0, totalWeight / maxPossibleWeight)

        let isJailbroken = !signals.isEmpty

        // Score: 100 = no jailbreak, 0 = confirmed jailbreak
        let score: Int
        if isJailbroken {
            score = max(0, Int(round((1.0 - confidence) * 50.0)))
        } else {
            score = 100
        }

        if isJailbroken {
            PMSSLogger.shared.warning(
                "Jailbreak detected with \(signals.count) signals, confidence: \(String(format: "%.2f", confidence))",
                module: "DeviceShield"
            )
        }

        return JailbreakDetectionResult(
            isJailbroken: isJailbroken,
            confidence: confidence,
            signals: signals,
            score: score
        )
    }

    // MARK: - Individual Checks

    /// Checks for the existence of known jailbreak-related files.
    private func checkFileExistence() -> [JailbreakSignal] {
        var signals: [JailbreakSignal] = []

        for path in Self.jailbreakPaths {
            if FileManager.default.fileExists(atPath: path) {
                signals.append(JailbreakSignal(
                    type: .fileExists,
                    description: "Jailbreak artifact found: \(path)",
                    weight: 0.8
                ))
            }
        }

        return signals
    }

    /// Checks if jailbreak-related URL schemes can be opened.
    private func checkURLSchemes() -> [JailbreakSignal] {
        #if canImport(UIKit) && !os(watchOS)
        var signals: [JailbreakSignal] = []

        for scheme in Self.jailbreakURLSchemes {
            if let url = URL(string: scheme) {
                // canOpenURL must be called on the main thread in some contexts,
                // but we check availability statically here.
                if UIApplication.shared.canOpenURL(url) {
                    signals.append(JailbreakSignal(
                        type: .urlSchemeAccessible,
                        description: "Jailbreak URL scheme accessible: \(scheme)",
                        weight: 0.7
                    ))
                }
            }
        }

        return signals
        #else
        return []
        #endif
    }

    /// Attempts to write a file outside the application sandbox.
    private func checkSandboxViolation() -> JailbreakSignal? {
        let testPath = "/private/jbtest_\(UUID().uuidString)"
        let testData = "pmss_jb_test".data(using: .utf8)

        do {
            try testData?.write(to: URL(fileURLWithPath: testPath))
            // If write succeeds, sandbox is broken
            try? FileManager.default.removeItem(atPath: testPath)
            return JailbreakSignal(
                type: .sandboxViolation,
                description: "Successfully wrote to restricted path: \(testPath)",
                weight: 1.0
            )
        } catch {
            // Expected behavior on non-jailbroken devices
            return nil
        }
    }

    /// Checks loaded dynamic libraries for known injection frameworks.
    private func checkDynamicLibraries() -> [JailbreakSignal] {
        var signals: [JailbreakSignal] = []

        #if canImport(Darwin)
        let imageCount = _dyld_image_count()

        for i in 0..<imageCount {
            guard let imageNamePtr = _dyld_get_image_name(i) else { continue }
            let imageName = String(cString: imageNamePtr)

            for fragment in Self.suspiciousDylibFragments {
                if imageName.localizedCaseInsensitiveContains(fragment) {
                    signals.append(JailbreakSignal(
                        type: .dynamicLibraryInjection,
                        description: "Suspicious dylib loaded: \(imageName)",
                        weight: 0.9
                    ))
                    break
                }
            }
        }
        #endif

        return signals
    }

    /// Tests whether fork() succeeds, which is normally blocked on stock iOS.
    /// Uses @_silgen_name because fork() is marked unavailable in newer SDKs.
    @_silgen_name("fork") private static func _fork() -> Int32

    private func checkForkAbility() -> JailbreakSignal? {
        #if canImport(Darwin) && !targetEnvironment(simulator)
        let pid = Self._fork()
        if pid >= 0 {
            // fork succeeded - this should not happen on a non-jailbroken device
            if pid == 0 {
                // Child process - exit immediately
                _exit(0)
            }
            // Parent process - wait for child
            var status: Int32 = 0
            waitpid(pid, &status, 0)

            return JailbreakSignal(
                type: .forkSucceeded,
                description: "fork() succeeded - sandbox is compromised",
                weight: 1.0
            )
        }
        #endif

        return nil
    }

    /// Checks for suspicious symlinks in system directories.
    private func checkSuspiciousSymlinks() -> [JailbreakSignal] {
        var signals: [JailbreakSignal] = []
        let fileManager = FileManager.default

        for path in Self.suspiciousSymlinks {
            var isDirectory: ObjCBool = false
            if fileManager.fileExists(atPath: path, isDirectory: &isDirectory) {
                // Check if it is a symlink
                if let attributes = try? fileManager.attributesOfItem(atPath: path),
                   let type = attributes[.type] as? FileAttributeType,
                   type == .typeSymbolicLink {
                    signals.append(JailbreakSignal(
                        type: .suspiciousSymlink,
                        description: "Suspicious symlink detected: \(path)",
                        weight: 0.6
                    ))
                }
            }
        }

        return signals
    }

    /// Checks for modifications to /etc/fstab.
    private func checkFstabModification() -> JailbreakSignal? {
        let fstabPath = "/etc/fstab"
        let fileManager = FileManager.default

        guard fileManager.fileExists(atPath: fstabPath),
              fileManager.isReadableFile(atPath: fstabPath) else {
            return nil
        }

        guard let contents = fileManager.contents(atPath: fstabPath),
              let fstabString = String(data: contents, encoding: .utf8) else {
            return nil
        }

        // Stock iOS fstab is minimal. Modified fstab usually contains
        // additional mount options or writable root filesystem entries.
        if fstabString.contains("rw,") || fstabString.count > 200 {
            return JailbreakSignal(
                type: .fstabModified,
                description: "/etc/fstab appears modified (writable root or extended content)",
                weight: 0.7
            )
        }

        return nil
    }

    /// Checks for package manager database artifacts beyond the primary paths.
    private func checkPackageManagers() -> [JailbreakSignal] {
        var signals: [JailbreakSignal] = []
        let fileManager = FileManager.default

        let packageManagerPaths: [(String, String)] = [
            ("/var/lib/dpkg/status", "dpkg"),
            ("/var/lib/dpkg/available", "dpkg"),
            ("/etc/apt/sources.list.d", "apt"),
            ("/etc/apt/sources.list", "apt"),
            ("/var/lib/undecimus", "unc0ver"),
            ("/var/binpack", "Chimera/Odyssey"),
            ("/usr/lib/libjailbreak.dylib", "generic jailbreak"),
            ("/jb/offsets.plist", "generic jailbreak"),
            ("/jb/amfid_payload.dylib", "generic jailbreak"),
            ("/var/containers/Bundle/tweaksupport", "TweakSupport"),
            ("/var/LIB/", "rootlessJB"),
            ("/var/ulb/", "rootlessJB")
        ]

        for (path, manager) in packageManagerPaths {
            if fileManager.fileExists(atPath: path) {
                signals.append(JailbreakSignal(
                    type: .packageManagerArtifact,
                    description: "Package manager artifact found (\(manager)): \(path)",
                    weight: 0.7
                ))
            }
        }

        return signals
    }
}

// MARK: - Jailbreak Detection Result

/// The result of a jailbreak detection assessment.
public struct JailbreakDetectionResult: Sendable {

    /// Whether the device is assessed as jailbroken.
    public let isJailbroken: Bool

    /// Confidence level from 0.0 (no evidence) to 1.0 (confirmed jailbreak).
    public let confidence: Double

    /// Individual signals that contributed to the assessment.
    public let signals: [JailbreakSignal]

    /// Trust score for this signal: 100 = clean, 0 = confirmed jailbreak.
    public let score: Int
}

// MARK: - Jailbreak Signal

/// A single jailbreak detection signal.
public struct JailbreakSignal: Sendable {

    /// The type of detection that produced this signal.
    public let type: JailbreakSignalType

    /// Human-readable description of the finding.
    public let description: String

    /// Weight of this signal toward overall confidence (0.0 to 1.0).
    public let weight: Double
}

// MARK: - Jailbreak Signal Type

/// Categories of jailbreak detection signals.
public enum JailbreakSignalType: String, Sendable {
    /// A known jailbreak-related file was found on the filesystem.
    case fileExists

    /// A jailbreak-related URL scheme is accessible.
    case urlSchemeAccessible

    /// The application sandbox has been violated.
    case sandboxViolation

    /// A suspicious dynamic library was detected in the process.
    case dynamicLibraryInjection

    /// The fork() system call succeeded (blocked on stock iOS).
    case forkSucceeded

    /// A suspicious symbolic link was found in a system directory.
    case suspiciousSymlink

    /// The /etc/fstab file has been modified from stock configuration.
    case fstabModified

    /// Package manager database artifacts were found.
    case packageManagerArtifact

    // Native C syscall probe signals (bypass-resistant)
    /// Raw syscall detected jailbreak file.
    case nativeSyscallFileExists
    /// Raw syscall sandbox write succeeded.
    case nativeSandboxEscape
    /// Raw syscall fstab shows writable root.
    case nativeFstabModified
    /// Raw syscall fork succeeded.
    case nativeForkAllowed
    /// Native dylib injection scan found hooking framework.
    case nativeDylibInjected
    /// Raw syscall lstat detected suspicious symlink.
    case nativeSymlinkDetected
    /// Native env check found DYLD_INSERT_LIBRARIES.
    case nativeEnvInjected
    /// Timing analysis detected hook overhead.
    case nativeTimingAnomaly
    /// Hooking framework symbol resolvable via dlsym.
    case nativeHookSymbolFound
    /// Mach-O code signature missing or invalid.
    case nativeMachoTampered
    /// Frida binary or port detected.
    case nativeFridaDetected
    /// Package manager database detected via raw stat.
    case nativePackageManager
    /// Root filesystem writable via raw access.
    case nativeWritableRoot
    /// libc function redirected by hooking framework.
    case nativeFuncRedirected
}
