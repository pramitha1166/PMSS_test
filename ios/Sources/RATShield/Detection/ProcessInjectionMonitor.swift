// PMSS - PayMedia Mobile Security Suite
// ProcessInjectionMonitor.swift - Dylib injection detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core

#if canImport(MachO)
import MachO
#endif

/// Detects process injection attempts on iOS by monitoring loaded dynamic libraries.
///
/// The monitor uses the following detection vectors:
/// - **Dylib enumeration**: Uses `_dyld_image_count()` and `_dyld_get_image_name()`
///   to enumerate all currently loaded shared libraries.
/// - **Artifact matching**: Compares loaded dylib names against known injection
///   frameworks (Frida, Cycript, Substrate, etc.).
/// - **Whitelist validation**: Flags dylibs that are not part of the system frameworks
///   or the application bundle.
/// - **DYLD environment detection**: Checks for `DYLD_INSERT_LIBRARIES` and related
///   environment variables that enable dylib injection.
/// - **Incremental scanning**: Detects newly loaded dylibs between scans, which may
///   indicate runtime injection.
///
/// ## Thread Safety
///
/// Implemented as an actor for serialized access to detection state.
public actor ProcessInjectionMonitor {

    // MARK: - Types

    /// A detected injection artifact.
    public struct InjectionArtifact: Sendable, Equatable {
        /// Full path of the injected dylib.
        public let path: String

        /// Short name extracted from the path.
        public let name: String

        /// The detection vector that flagged this artifact.
        public let detectionVector: DetectionVector

        /// The known RAT family, if matched.
        public let ratFamily: String?

        public init(
            path: String,
            name: String,
            detectionVector: DetectionVector,
            ratFamily: String? = nil
        ) {
            self.path = path
            self.name = name
            self.detectionVector = detectionVector
            self.ratFamily = ratFamily
        }
    }

    /// The detection vector that identified the injection.
    public enum DetectionVector: String, Sendable, Equatable {
        /// Matched against the RAT signature database.
        case signatureMatch
        /// Dylib is not from a system or app bundle path.
        case unknownOrigin
        /// DYLD_INSERT_LIBRARIES environment variable detected.
        case dyldInsertLibraries
        /// New dylib loaded between scans (runtime injection).
        case runtimeInjection
        /// Known hooking framework detected.
        case hookingFramework
    }

    /// Result of a process injection scan.
    public struct ProcessInjectionResult: Sendable {
        /// Whether any injection artifacts were detected.
        public let isCompromised: Bool

        /// All detected injection artifacts.
        public let artifacts: [InjectionArtifact]

        /// Total number of dylibs enumerated.
        public let totalDylibCount: Int

        /// Number of new dylibs since the last scan.
        public let newDylibCount: Int

        /// Whether DYLD_INSERT_LIBRARIES was detected.
        public let dyldInsertDetected: Bool

        /// The highest severity of all detections.
        public let maxSeverity: Severity

        /// Timestamp of this scan.
        public let timestamp: Date

        /// Threat classes triggered by this scan.
        public let threatClasses: [ThreatClass]

        public init(
            isCompromised: Bool = false,
            artifacts: [InjectionArtifact] = [],
            totalDylibCount: Int = 0,
            newDylibCount: Int = 0,
            dyldInsertDetected: Bool = false,
            maxSeverity: Severity = .info,
            timestamp: Date = Date(),
            threatClasses: [ThreatClass] = []
        ) {
            self.isCompromised = isCompromised
            self.artifacts = artifacts
            self.totalDylibCount = totalDylibCount
            self.newDylibCount = newDylibCount
            self.dyldInsertDetected = dyldInsertDetected
            self.maxSeverity = maxSeverity
            self.timestamp = timestamp
            self.threatClasses = threatClasses
        }

        /// A clean result indicating no injection detected.
        public static let clean = ProcessInjectionResult()
    }

    // MARK: - Properties

    /// The RAT signature database for artifact matching.
    private let signatureDb: RATSignatureDatabase

    /// Dylibs recorded during the initial baseline scan.
    private var baselineDylibs: Set<String> = []

    /// Dylibs seen in the most recent scan.
    private var lastKnownDylibs: Set<String> = []

    /// Whether the baseline has been established.
    private var baselineEstablished: Bool = false

    /// Whether the monitor is actively running.
    private(set) var isRunning: Bool = false

    /// System framework path prefixes considered safe.
    private static let systemPrefixes: [String] = [
        "/System/Library/",
        "/usr/lib/",
        "/Library/Apple/",
        "/Developer/Library/",
        "/AppleInternal/"
    ]

    /// Known hooking framework indicators (case-insensitive substring match).
    private static let hookingIndicators: [String] = [
        "frida",
        "cycript",
        "substrate",
        "substitute",
        "libhooker",
        "shadow",
        "xposed",
        "objection",
        "needle",
        "reveal",
        "flex",
        "introspy"
    ]

    /// DYLD environment variables that enable injection.
    private static let dyldEnvVars: [String] = [
        "DYLD_INSERT_LIBRARIES",
        "DYLD_FORCE_FLAT_NAMESPACE",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH"
    ]

    // MARK: - Initialization

    /// Creates a process injection monitor with the specified signature database.
    ///
    /// - Parameter signatureDb: The signature database for artifact lookups.
    public init(signatureDb: RATSignatureDatabase) {
        self.signatureDb = signatureDb
    }

    // MARK: - Lifecycle

    /// Starts the monitor and establishes the dylib baseline.
    public func start() {
        guard !isRunning else { return }
        isRunning = true

        // Establish baseline
        let currentDylibs = enumerateLoadedDylibs()
        baselineDylibs = currentDylibs
        lastKnownDylibs = currentDylibs
        baselineEstablished = true

        PMSSLogger.shared.info(
            "ProcessInjectionMonitor started (baseline: \(currentDylibs.count) dylibs)",
            module: "RATShield"
        )
    }

    /// Stops the monitor and clears the baseline.
    public func stop() {
        isRunning = false
        baselineDylibs.removeAll()
        lastKnownDylibs.removeAll()
        baselineEstablished = false

        PMSSLogger.shared.info("ProcessInjectionMonitor stopped", module: "RATShield")
    }

    // MARK: - Scanning

    /// Performs a full process injection scan.
    ///
    /// Enumerates loaded dylibs, checks for known injection artifacts,
    /// validates against the whitelist, and detects environment variable abuse.
    ///
    /// - Returns: A ``ProcessInjectionResult`` summarizing all findings.
    public func scan() async -> ProcessInjectionResult {
        var artifacts: [InjectionArtifact] = []
        var threatClasses: Set<ThreatClass> = []

        // Enumerate current dylibs
        let currentDylibs = enumerateLoadedDylibs()
        let totalCount = currentDylibs.count

        // Detect new dylibs since last scan (runtime injection)
        var newDylibs: Set<String> = []
        if baselineEstablished {
            newDylibs = currentDylibs.subtracting(lastKnownDylibs)
        }
        lastKnownDylibs = currentDylibs

        // Check each dylib
        for dylibPath in currentDylibs {
            let name = extractDylibName(from: dylibPath)

            // Check against signature database
            let isKnownArtifact = await signatureDb.isKnownInjectionArtifact(name)
            if isKnownArtifact {
                artifacts.append(InjectionArtifact(
                    path: dylibPath,
                    name: name,
                    detectionVector: .signatureMatch,
                    ratFamily: identifyRATFamily(for: name)
                ))
                threatClasses.insert(.processInjection)
                continue
            }

            // Check for known hooking frameworks
            if isHookingFramework(name: name, path: dylibPath) {
                artifacts.append(InjectionArtifact(
                    path: dylibPath,
                    name: name,
                    detectionVector: .hookingFramework,
                    ratFamily: identifyRATFamily(for: name)
                ))
                threatClasses.insert(.processInjection)
                continue
            }

            // Check if dylib is from an unknown (non-system, non-app) path
            if !isSystemOrAppDylib(path: dylibPath) {
                artifacts.append(InjectionArtifact(
                    path: dylibPath,
                    name: name,
                    detectionVector: .unknownOrigin,
                    ratFamily: nil
                ))
                threatClasses.insert(.processInjection)
                continue
            }
        }

        // Flag newly injected dylibs
        for dylibPath in newDylibs {
            let name = extractDylibName(from: dylibPath)
            // Only flag if not already detected by another vector
            let alreadyDetected = artifacts.contains { $0.path == dylibPath }
            if !alreadyDetected && !isSystemOrAppDylib(path: dylibPath) {
                artifacts.append(InjectionArtifact(
                    path: dylibPath,
                    name: name,
                    detectionVector: .runtimeInjection,
                    ratFamily: nil
                ))
                threatClasses.insert(.processInjection)
            }
        }

        // Check DYLD environment variables
        let dyldInsertDetected = checkDYLDEnvironment()
        if dyldInsertDetected {
            artifacts.append(InjectionArtifact(
                path: "DYLD_INSERT_LIBRARIES",
                name: "DYLD_INSERT_LIBRARIES",
                detectionVector: .dyldInsertLibraries,
                ratFamily: nil
            ))
            threatClasses.insert(.processInjection)
        }

        // Determine max severity
        let maxSeverity = determineMaxSeverity(artifacts: artifacts)

        return ProcessInjectionResult(
            isCompromised: !artifacts.isEmpty,
            artifacts: artifacts,
            totalDylibCount: totalCount,
            newDylibCount: newDylibs.count,
            dyldInsertDetected: dyldInsertDetected,
            maxSeverity: maxSeverity,
            timestamp: Date(),
            threatClasses: Array(threatClasses)
        )
    }

    // MARK: - Dylib Enumeration

    /// Returns the current baseline dylib set. Used for testing.
    public func currentBaseline() -> Set<String> {
        baselineDylibs
    }

    /// Enumerates all currently loaded dynamic libraries.
    ///
    /// Uses `_dyld_image_count()` and `_dyld_get_image_name()` to iterate
    /// over all loaded Mach-O images.
    ///
    /// - Returns: A set of dylib paths.
    private func enumerateLoadedDylibs() -> Set<String> {
        var dylibs = Set<String>()

        let count = _dyld_image_count()
        for i in 0..<count {
            if let namePtr = _dyld_get_image_name(i) {
                let name = String(cString: namePtr)
                dylibs.insert(name)
            }
        }

        return dylibs
    }

    /// Extracts the short dylib name from a full path.
    private func extractDylibName(from path: String) -> String {
        let url = URL(fileURLWithPath: path)
        return url.lastPathComponent
    }

    /// Checks whether a dylib path belongs to a system framework or the app bundle.
    private func isSystemOrAppDylib(path: String) -> Bool {
        // System frameworks
        for prefix in Self.systemPrefixes {
            if path.hasPrefix(prefix) {
                return true
            }
        }

        // App bundle
        if let bundlePath = Bundle.main.bundlePath.addingPercentEncoding(
            withAllowedCharacters: .urlPathAllowed
        ) {
            let decodedBundlePath = bundlePath.removingPercentEncoding ?? bundlePath
            if path.hasPrefix(decodedBundlePath) {
                return true
            }
        }

        // Also accept the raw bundle path
        if path.hasPrefix(Bundle.main.bundlePath) {
            return true
        }

        return false
    }

    /// Checks whether a dylib name indicates a known hooking framework.
    private func isHookingFramework(name: String, path: String) -> Bool {
        let loweredName = name.lowercased()
        let loweredPath = path.lowercased()

        for indicator in Self.hookingIndicators {
            if loweredName.contains(indicator) || loweredPath.contains(indicator) {
                return true
            }
        }

        return false
    }

    /// Checks for DYLD injection environment variables.
    private func checkDYLDEnvironment() -> Bool {
        for envVar in Self.dyldEnvVars {
            if ProcessInfo.processInfo.environment[envVar] != nil {
                PMSSLogger.shared.warning(
                    "DYLD injection env var detected: \(envVar)",
                    module: "RATShield"
                )
                return true
            }
        }
        return false
    }

    /// Identifies the RAT family for a given dylib name.
    private func identifyRATFamily(for name: String) -> String? {
        let lowered = name.lowercased()
        if lowered.contains("frida") { return "Frida" }
        if lowered.contains("cycript") || lowered.contains("cynject") { return "Cycript" }
        if lowered.contains("substrate") || lowered.contains("cydiasubstrate") { return "Cydia Substrate" }
        if lowered.contains("substitute") { return "Substitute" }
        if lowered.contains("libhooker") { return "libhooker" }
        if lowered.contains("objection") { return "Objection" }
        return nil
    }

    /// Determines the maximum severity from all detected artifacts.
    private func determineMaxSeverity(artifacts: [InjectionArtifact]) -> Severity {
        if artifacts.isEmpty { return .info }

        var maxSeverity: Severity = .low

        for artifact in artifacts {
            switch artifact.detectionVector {
            case .signatureMatch, .hookingFramework, .dyldInsertLibraries:
                if .critical > maxSeverity { maxSeverity = .critical }
            case .runtimeInjection:
                if .high > maxSeverity { maxSeverity = .high }
            case .unknownOrigin:
                if .medium > maxSeverity { maxSeverity = .medium }
            }
        }

        return maxSeverity
    }
}
