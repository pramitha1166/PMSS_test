// PMSS - PayMedia Mobile Security Suite
// SubstrateDetector.swift - Substrate/hooking framework detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
#if canImport(Darwin)
import Darwin
#endif
#if canImport(MachO)
import MachO
#endif

/// Result of a Substrate/hooking framework detection scan.
///
/// Contains the overall detection verdict and the specific signals
/// that triggered the detection.
public struct SubstrateDetectionResult: Sendable {
    /// Whether any hooking framework was detected.
    public let isDetected: Bool

    /// The individual detection signals that were triggered.
    public let triggeredSignals: [Signal]

    /// Individual hooking framework detection signals.
    public enum Signal: String, Sendable, CaseIterable {
        /// MobileSubstrate files found on the filesystem.
        case mobileSubstrateFiles
        /// Substitute framework files found.
        case substituteFiles
        /// libhooker framework files found.
        case libhookerFiles
        /// Substrate/hooking dylibs loaded into the process.
        case hookingDylibLoaded
        /// Substrate or hooking library paths found.
        case substrateLibraryPaths
        /// Method swizzling or hooking signatures detected.
        case hookingSignaturesDetected
    }
}

/// Detects Cydia Substrate and alternative hooking frameworks.
///
/// Cydia Substrate (now known as Substrate) is the de-facto hooking
/// framework on jailbroken iOS devices. Modern alternatives include
/// Substitute and libhooker. This detector identifies all three.
///
/// Detection signals include:
///
/// 1. **MobileSubstrate files** - `/Library/MobileSubstrate/` directory contents.
/// 2. **Substitute files** - The Substitute framework installation paths.
/// 3. **libhooker files** - libhooker installation paths.
/// 4. **Dylib scanning** - Loaded images matching hooking framework patterns.
/// 5. **Library paths** - Known hooking library installation directories.
/// 6. **Hooking signatures** - Runtime detection of method interception.
///
/// ## Thread Safety
///
/// `SubstrateDetector` is a `Sendable` struct with no mutable state.
public struct SubstrateDetector: Sendable {

    /// Shared detector instance.
    public static let shared = SubstrateDetector()

    // MARK: - Known Paths

    /// Filesystem paths associated with MobileSubstrate.
    private static let mobileSubstratePaths: [String] = [
        "/Library/MobileSubstrate",
        "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/Library/MobileSubstrate/DynamicLibraries",
        "/Library/MobileSubstrate/DynamicLibraries.plist"
    ]

    /// Filesystem paths associated with Substitute.
    private static let substitutePaths: [String] = [
        "/usr/lib/libsubstitute.dylib",
        "/usr/lib/libsubstitute.0.dylib",
        "/usr/lib/substitute-inserter.dylib",
        "/usr/lib/substitute-loader.dylib"
    ]

    /// Filesystem paths associated with libhooker.
    private static let libhookerPaths: [String] = [
        "/usr/lib/libhooker.dylib",
        "/usr/lib/libhooker1.dylib",
        "/usr/lib/libblackjack.dylib",
        "/usr/libexec/libhooker/pspawn_payload.dylib"
    ]

    /// Substrate-related library paths.
    private static let substrateLibPaths: [String] = [
        "/usr/lib/substrate",
        "/usr/lib/libsubstrate.dylib",
        "/usr/lib/CydiaSubstrate.framework",
        "/Library/Frameworks/CydiaSubstrate.framework"
    ]

    /// Dylib image name patterns associated with hooking frameworks.
    private static let hookingDylibPatterns: [String] = [
        "SubstrateLoader",
        "SubstrateLinker",
        "SubstrateInserter",
        "CydiaSubstrate",
        "MobileSubstrate",
        "substrate",
        "substitute",
        "libhooker",
        "libblackjack",
        "TweakInject"
    ]

    /// Known hooking-related symbols.
    private static let hookingSymbols: [String] = [
        "MSHookFunction",
        "MSHookMessageEx",
        "MSFindSymbol",
        "MSGetImageByName",
        "SubGetImageByName",
        "SubHookFunction",
        "SubHookMessageEx",
        "LHHookFunction",
        "LHOpenImage"
    ]

    // MARK: - Public API

    /// Runs all Substrate/hooking framework detection checks.
    ///
    /// Each check is independent and runs regardless of prior results.
    ///
    /// - Returns: A ``SubstrateDetectionResult`` with the overall verdict and triggered signals.
    public func detect() -> SubstrateDetectionResult {
        var signals: [SubstrateDetectionResult.Signal] = []

        if checkMobileSubstrateFiles() {
            signals.append(.mobileSubstrateFiles)
        }

        if checkSubstituteFiles() {
            signals.append(.substituteFiles)
        }

        if checkLibhookerFiles() {
            signals.append(.libhookerFiles)
        }

        if checkHookingDylibs() {
            signals.append(.hookingDylibLoaded)
        }

        if checkSubstrateLibraryPaths() {
            signals.append(.substrateLibraryPaths)
        }

        if checkHookingSignatures() {
            signals.append(.hookingSignaturesDetected)
        }

        return SubstrateDetectionResult(
            isDetected: !signals.isEmpty,
            triggeredSignals: signals
        )
    }

    // MARK: - Individual Checks

    /// Checks for MobileSubstrate installation files.
    ///
    /// - Returns: `true` if any MobileSubstrate path exists.
    public func checkMobileSubstrateFiles() -> Bool {
        let fileManager = FileManager.default
        for path in Self.mobileSubstratePaths {
            if fileManager.fileExists(atPath: path) {
                return true
            }
        }
        return false
    }

    /// Checks for Substitute framework installation files.
    ///
    /// - Returns: `true` if any Substitute path exists.
    public func checkSubstituteFiles() -> Bool {
        let fileManager = FileManager.default
        for path in Self.substitutePaths {
            if fileManager.fileExists(atPath: path) {
                return true
            }
        }
        return false
    }

    /// Checks for libhooker framework installation files.
    ///
    /// - Returns: `true` if any libhooker path exists.
    public func checkLibhookerFiles() -> Bool {
        let fileManager = FileManager.default
        for path in Self.libhookerPaths {
            if fileManager.fileExists(atPath: path) {
                return true
            }
        }
        return false
    }

    /// Scans loaded dylib images for hooking framework patterns.
    ///
    /// Iterates through all images registered with the dynamic linker
    /// and checks for name patterns matching known hooking frameworks.
    ///
    /// - Returns: `true` if a hooking framework dylib is loaded.
    public func checkHookingDylibs() -> Bool {
        let imageCount = _dyld_image_count()
        for i in 0..<imageCount {
            guard let imageName = _dyld_get_image_name(i) else { continue }
            let name = String(cString: imageName).lowercased()
            for pattern in Self.hookingDylibPatterns {
                if name.contains(pattern.lowercased()) {
                    return true
                }
            }
        }
        return false
    }

    /// Checks for Substrate library installation paths.
    ///
    /// - Returns: `true` if any Substrate library path exists.
    public func checkSubstrateLibraryPaths() -> Bool {
        let fileManager = FileManager.default
        for path in Self.substrateLibPaths {
            if fileManager.fileExists(atPath: path) {
                return true
            }
        }
        return false
    }

    /// Detects hooking signatures by checking for known hooking symbols.
    ///
    /// Attempts to resolve known hooking function symbols (e.g., `MSHookFunction`,
    /// `SubHookFunction`, `LHHookFunction`) in the global symbol namespace.
    /// Resolvable symbols indicate a hooking framework is loaded and active.
    ///
    /// - Returns: `true` if hooking signatures are detected.
    public func checkHookingSignatures() -> Bool {
        guard let handle = dlopen(nil, RTLD_NOW) else { return false }
        defer { dlclose(handle) }

        for symbol in Self.hookingSymbols {
            if dlsym(handle, symbol) != nil {
                return true
            }
        }

        return false
    }
}
