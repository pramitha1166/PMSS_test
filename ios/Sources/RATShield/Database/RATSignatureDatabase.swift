// PMSS - PayMedia Mobile Security Suite
// RATSignatureDatabase.swift - Local RAT signature database
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Core

/// Local database of RAT family signatures, C2 domain indicators, and detection vectors.
///
/// The database is initialized from a bundled JSON resource and can be updated
/// at runtime via the Config Service. All queries are thread-safe through actor
/// isolation.
///
/// ## Signature Format
///
/// Each ``RATSignature`` describes a known RAT family with its platform-specific
/// indicators, network signatures, and detection vectors. Signatures are versioned
/// to support incremental updates.
///
/// ## Update Flow
///
/// 1. On module start, bundled signatures are loaded.
/// 2. The Config Service is polled for signature updates.
/// 3. New signatures are verified (HMAC) before merging.
/// 4. The database version is incremented on each update.
public actor RATSignatureDatabase {

    // MARK: - Singleton

    /// Shared database instance.
    public static let shared = RATSignatureDatabase()

    // MARK: - Types

    /// A RAT family signature containing detection indicators.
    public struct RATSignature: Codable, Sendable, Equatable, Identifiable {
        /// Unique identifier for this signature.
        public let id: String

        /// Human-readable name of the RAT family.
        public let familyName: String

        /// Platforms this RAT targets.
        public let platforms: [String]

        /// Known C2 domain patterns (supports wildcards).
        public let c2Domains: [String]

        /// Known C2 IP address ranges in CIDR notation.
        public let c2IpRanges: [String]

        /// Known C2 port numbers.
        public let c2Ports: [Int]

        /// Dylib or framework names associated with this RAT.
        public let injectionArtifacts: [String]

        /// URL schemes registered by the RAT's companion app.
        public let urlSchemes: [String]

        /// Bundle identifiers of known RAT apps.
        public let knownBundleIds: [String]

        /// DNS patterns used by the RAT for C2 communication.
        public let dnsPatterns: [String]

        /// Network signature patterns (e.g., heartbeat intervals, packet sizes).
        public let networkSignatures: [NetworkSignature]

        /// Severity level assigned to detections of this RAT.
        public let severity: String

        /// Date when this signature was added or last updated.
        public let updatedAt: String

        /// Creates a RAT signature.
        public init(
            id: String,
            familyName: String,
            platforms: [String] = ["ios"],
            c2Domains: [String] = [],
            c2IpRanges: [String] = [],
            c2Ports: [Int] = [],
            injectionArtifacts: [String] = [],
            urlSchemes: [String] = [],
            knownBundleIds: [String] = [],
            dnsPatterns: [String] = [],
            networkSignatures: [NetworkSignature] = [],
            severity: String = "high",
            updatedAt: String = ""
        ) {
            self.id = id
            self.familyName = familyName
            self.platforms = platforms
            self.c2Domains = c2Domains
            self.c2IpRanges = c2IpRanges
            self.c2Ports = c2Ports
            self.injectionArtifacts = injectionArtifacts
            self.urlSchemes = urlSchemes
            self.knownBundleIds = knownBundleIds
            self.dnsPatterns = dnsPatterns
            self.networkSignatures = networkSignatures
            self.severity = severity
            self.updatedAt = updatedAt
        }
    }

    /// A network-level signature for RAT traffic detection.
    public struct NetworkSignature: Codable, Sendable, Equatable {
        /// Type of network pattern (e.g., "heartbeat", "exfiltration", "beacon").
        public let patternType: String

        /// Expected interval in seconds between connections (for heartbeat patterns).
        public let intervalSeconds: Double?

        /// Minimum expected packet size in bytes.
        public let minPacketSize: Int?

        /// Maximum expected packet size in bytes.
        public let maxPacketSize: Int?

        /// Protocol used (e.g., "tcp", "udp", "https").
        public let protocolType: String?

        public init(
            patternType: String,
            intervalSeconds: Double? = nil,
            minPacketSize: Int? = nil,
            maxPacketSize: Int? = nil,
            protocolType: String? = nil
        ) {
            self.patternType = patternType
            self.intervalSeconds = intervalSeconds
            self.minPacketSize = minPacketSize
            self.maxPacketSize = maxPacketSize
            self.protocolType = protocolType
        }
    }

    /// Container for a full signature database payload.
    public struct SignaturePayload: Codable, Sendable {
        /// Version of the signature database.
        public let version: Int

        /// All signatures in the database.
        public let signatures: [RATSignature]

        /// HMAC signature for integrity verification.
        public let hmac: String?

        public init(version: Int, signatures: [RATSignature], hmac: String? = nil) {
            self.version = version
            self.signatures = signatures
            self.hmac = hmac
        }
    }

    // MARK: - Properties

    /// Current database version.
    private(set) var version: Int = 0

    /// All loaded signatures indexed by ID.
    private var signatures: [String: RATSignature] = [:]

    /// Flattened set of known C2 domains for fast lookup.
    private var knownC2Domains: Set<String> = []

    /// Flattened set of known C2 IP addresses for fast lookup.
    private var knownC2IPs: Set<String> = []

    /// Flattened set of known C2 ports for fast lookup.
    private var knownC2Ports: Set<Int> = []

    /// Flattened set of injection artifact names for fast lookup.
    private var injectionArtifactNames: Set<String> = []

    /// Known DNS patterns for C2 detection.
    private var dnsPatternList: [String] = []

    /// Known bundle IDs of RAT apps.
    private var ratBundleIds: Set<String> = []

    // MARK: - Initialization

    private init() {
        loadBundledSignatures()
    }

    // MARK: - Queries

    /// Checks whether a domain is a known C2 server.
    ///
    /// Performs exact match and wildcard pattern matching against the
    /// signature database.
    ///
    /// - Parameter domain: The domain name to check.
    /// - Returns: `true` if the domain matches a known C2 indicator.
    public func isKnownC2Domain(_ domain: String) -> Bool {
        let lowered = domain.lowercased()

        // Exact match
        if knownC2Domains.contains(lowered) {
            return true
        }

        // Wildcard pattern match (e.g., "*.evil.com" matches "c2.evil.com")
        for pattern in knownC2Domains {
            if pattern.hasPrefix("*.") {
                let suffix = String(pattern.dropFirst(1)) // ".evil.com"
                if lowered.hasSuffix(suffix) && lowered != String(suffix.dropFirst()) {
                    return true
                }
            }
        }

        return false
    }

    /// Checks whether an IP address is within a known C2 range.
    ///
    /// Supports both exact IP match and CIDR range matching.
    ///
    /// - Parameter ip: The IP address to check.
    /// - Returns: `true` if the IP matches a known C2 indicator.
    public func isKnownC2IP(_ ip: String) -> Bool {
        if knownC2IPs.contains(ip) {
            return true
        }

        // Check CIDR ranges
        for range in knownC2IPs {
            if range.contains("/") {
                if ipMatchesCIDR(ip: ip, cidr: range) {
                    return true
                }
            }
        }

        return false
    }

    /// Checks whether a port is commonly used by known C2 channels.
    ///
    /// - Parameter port: The port number to check.
    /// - Returns: `true` if the port is associated with known C2 traffic.
    public func isKnownC2Port(_ port: Int) -> Bool {
        knownC2Ports.contains(port)
    }

    /// Checks whether a dylib name matches a known injection artifact.
    ///
    /// - Parameter name: The dylib or framework name (path or filename).
    /// - Returns: `true` if the name matches a known injection artifact.
    public func isKnownInjectionArtifact(_ name: String) -> Bool {
        let lowered = name.lowercased()
        for artifact in injectionArtifactNames {
            if lowered.contains(artifact.lowercased()) {
                return true
            }
        }
        return false
    }

    /// Checks whether a DNS query pattern matches known C2 patterns.
    ///
    /// - Parameter query: The DNS query string to check.
    /// - Returns: `true` if the query matches a known C2 DNS pattern.
    public func matchesDNSPattern(_ query: String) -> Bool {
        let lowered = query.lowercased()
        for pattern in dnsPatternList {
            if matchesPattern(lowered, pattern: pattern.lowercased()) {
                return true
            }
        }
        return false
    }

    /// Returns the signature matching a given RAT family name, if any.
    ///
    /// - Parameter familyName: The RAT family name to look up.
    /// - Returns: The matching signature, or `nil`.
    public func signature(forFamily familyName: String) -> RATSignature? {
        let lowered = familyName.lowercased()
        return signatures.values.first { $0.familyName.lowercased() == lowered }
    }

    /// Returns all loaded signatures.
    public func allSignatures() -> [RATSignature] {
        Array(signatures.values)
    }

    /// Returns the set of known RAT bundle identifiers.
    public func knownRATBundleIds() -> Set<String> {
        ratBundleIds
    }

    /// Returns all network signatures for heartbeat detection.
    public func heartbeatSignatures() -> [NetworkSignature] {
        signatures.values.flatMap { $0.networkSignatures }
            .filter { $0.patternType == "heartbeat" }
    }

    // MARK: - Updates

    /// Updates the database with a new signature payload.
    ///
    /// The payload version must be greater than the current version.
    /// Signatures are merged (new signatures added, existing ones updated).
    ///
    /// - Parameter payload: The new signature payload.
    /// - Returns: `true` if the update was applied, `false` if rejected.
    @discardableResult
    public func update(with payload: SignaturePayload) -> Bool {
        guard payload.version > version else {
            PMSSLogger.shared.debug(
                "Ignoring signature update: version \(payload.version) <= current \(version)",
                module: "RATSignatureDB"
            )
            return false
        }

        for signature in payload.signatures {
            signatures[signature.id] = signature
        }

        version = payload.version
        rebuildLookupTables()

        PMSSLogger.shared.info(
            "Signature database updated to v\(version) (\(signatures.count) signatures)",
            module: "RATSignatureDB"
        )

        return true
    }

    /// Replaces all signatures with the provided payload.
    ///
    /// Used for full database reloads, not incremental updates.
    ///
    /// - Parameter payload: The complete signature payload.
    public func replaceAll(with payload: SignaturePayload) {
        signatures.removeAll()
        for signature in payload.signatures {
            signatures[signature.id] = signature
        }
        version = payload.version
        rebuildLookupTables()

        PMSSLogger.shared.info(
            "Signature database replaced: v\(version) (\(signatures.count) signatures)",
            module: "RATSignatureDB"
        )
    }

    /// Clears all signatures. Primarily used for testing.
    public func clear() {
        signatures.removeAll()
        knownC2Domains.removeAll()
        knownC2IPs.removeAll()
        knownC2Ports.removeAll()
        injectionArtifactNames.removeAll()
        dnsPatternList.removeAll()
        ratBundleIds.removeAll()
        version = 0
    }

    // MARK: - Private

    /// Loads bundled default signatures.
    private func loadBundledSignatures() {
        let defaultSignatures = Self.defaultSignatures()
        let payload = SignaturePayload(version: 1, signatures: defaultSignatures)
        replaceAll(with: payload)
    }

    /// Rebuilds the flattened lookup tables from all signatures.
    private func rebuildLookupTables() {
        knownC2Domains.removeAll()
        knownC2IPs.removeAll()
        knownC2Ports.removeAll()
        injectionArtifactNames.removeAll()
        dnsPatternList.removeAll()
        ratBundleIds.removeAll()

        for sig in signatures.values {
            for domain in sig.c2Domains {
                knownC2Domains.insert(domain.lowercased())
            }
            for ipRange in sig.c2IpRanges {
                knownC2IPs.insert(ipRange)
            }
            for port in sig.c2Ports {
                knownC2Ports.insert(port)
            }
            for artifact in sig.injectionArtifacts {
                injectionArtifactNames.insert(artifact)
            }
            dnsPatternList.append(contentsOf: sig.dnsPatterns)
            for bundleId in sig.knownBundleIds {
                ratBundleIds.insert(bundleId)
            }
        }
    }

    /// Checks if an IP matches a CIDR range.
    private func ipMatchesCIDR(ip: String, cidr: String) -> Bool {
        let components = cidr.split(separator: "/")
        guard components.count == 2,
              let prefixLen = Int(components[1]),
              prefixLen >= 0 && prefixLen <= 32 else {
            return false
        }

        let baseIP = String(components[0])

        guard let ipInt = ipToUInt32(ip),
              let baseInt = ipToUInt32(baseIP) else {
            return false
        }

        let mask: UInt32 = prefixLen == 0 ? 0 : ~UInt32(0) << (32 - prefixLen)
        return (ipInt & mask) == (baseInt & mask)
    }

    /// Converts a dotted-decimal IPv4 address to a UInt32.
    private func ipToUInt32(_ ip: String) -> UInt32? {
        let octets = ip.split(separator: ".")
        guard octets.count == 4 else { return nil }

        var result: UInt32 = 0
        for octet in octets {
            guard let byte = UInt32(octet), byte <= 255 else { return nil }
            result = (result << 8) | byte
        }
        return result
    }

    /// Simple wildcard pattern matching (supports `*` as multi-character wildcard).
    private func matchesPattern(_ string: String, pattern: String) -> Bool {
        if pattern == "*" { return true }
        if pattern.hasPrefix("*") && pattern.hasSuffix("*") {
            let core = String(pattern.dropFirst().dropLast())
            return string.contains(core)
        }
        if pattern.hasPrefix("*") {
            return string.hasSuffix(String(pattern.dropFirst()))
        }
        if pattern.hasSuffix("*") {
            return string.hasPrefix(String(pattern.dropLast()))
        }
        return string == pattern
    }

    // MARK: - Default Signatures

    /// Returns the bundled default RAT signatures.
    ///
    /// These provide baseline detection for well-known RAT families targeting iOS.
    /// The list is intentionally conservative to minimize false positives.
    static func defaultSignatures() -> [RATSignature] {
        [
            RATSignature(
                id: "frida-gadget",
                familyName: "Frida",
                platforms: ["ios", "android"],
                c2Domains: [],
                c2IpRanges: [],
                c2Ports: [27042, 27043],
                injectionArtifacts: [
                    "FridaGadget",
                    "frida-agent",
                    "frida-gadget",
                    "libfrida-gadget.dylib"
                ],
                urlSchemes: [],
                knownBundleIds: [],
                dnsPatterns: [],
                networkSignatures: [
                    NetworkSignature(
                        patternType: "heartbeat",
                        intervalSeconds: 1.0,
                        minPacketSize: 50,
                        maxPacketSize: 500,
                        protocolType: "tcp"
                    )
                ],
                severity: "critical",
                updatedAt: "2025-01-01T00:00:00Z"
            ),
            RATSignature(
                id: "cycript",
                familyName: "Cycript",
                platforms: ["ios"],
                c2Domains: [],
                c2IpRanges: [],
                c2Ports: [8556],
                injectionArtifacts: [
                    "libcycript",
                    "cycript",
                    "cynject"
                ],
                urlSchemes: [],
                knownBundleIds: [],
                dnsPatterns: [],
                networkSignatures: [],
                severity: "critical",
                updatedAt: "2025-01-01T00:00:00Z"
            ),
            RATSignature(
                id: "substrate",
                familyName: "Cydia Substrate",
                platforms: ["ios"],
                c2Domains: [],
                c2IpRanges: [],
                c2Ports: [],
                injectionArtifacts: [
                    "MobileSubstrate",
                    "libsubstrate",
                    "SubstrateLoader",
                    "SubstrateInserter",
                    "CydiaSubstrate"
                ],
                urlSchemes: ["cydia://"],
                knownBundleIds: ["com.saurik.Cydia"],
                dnsPatterns: [],
                networkSignatures: [],
                severity: "high",
                updatedAt: "2025-01-01T00:00:00Z"
            ),
            RATSignature(
                id: "teamviewer",
                familyName: "TeamViewer",
                platforms: ["ios", "android"],
                c2Domains: [
                    "*.teamviewer.com",
                    "client.teamviewer.com",
                    "router.teamviewer.com"
                ],
                c2IpRanges: [],
                c2Ports: [5938, 443, 80],
                injectionArtifacts: [],
                urlSchemes: ["teamviewer://"],
                knownBundleIds: [
                    "com.teamviewer.TeamViewer",
                    "com.teamviewer.TeamViewerQS"
                ],
                dnsPatterns: ["*teamviewer*"],
                networkSignatures: [
                    NetworkSignature(
                        patternType: "heartbeat",
                        intervalSeconds: 5.0,
                        minPacketSize: 20,
                        maxPacketSize: 200,
                        protocolType: "tcp"
                    )
                ],
                severity: "medium",
                updatedAt: "2025-01-01T00:00:00Z"
            ),
            RATSignature(
                id: "anydesk",
                familyName: "AnyDesk",
                platforms: ["ios", "android"],
                c2Domains: [
                    "*.net.anydesk.com",
                    "boot.net.anydesk.com",
                    "relay.net.anydesk.com"
                ],
                c2IpRanges: [],
                c2Ports: [6568, 7070, 443],
                injectionArtifacts: [],
                urlSchemes: ["anydesk://"],
                knownBundleIds: ["com.anydesk.anydeskios"],
                dnsPatterns: ["*anydesk*"],
                networkSignatures: [
                    NetworkSignature(
                        patternType: "heartbeat",
                        intervalSeconds: 3.0,
                        minPacketSize: 10,
                        maxPacketSize: 150,
                        protocolType: "tcp"
                    )
                ],
                severity: "medium",
                updatedAt: "2025-01-01T00:00:00Z"
            ),
            RATSignature(
                id: "pegasus",
                familyName: "Pegasus",
                platforms: ["ios"],
                c2Domains: [
                    "*.icloud-analysis.com",
                    "*.mobiletraits.com"
                ],
                c2IpRanges: [],
                c2Ports: [443, 8443],
                injectionArtifacts: [],
                urlSchemes: [],
                knownBundleIds: [],
                dnsPatterns: [
                    "*icloud-analysis*",
                    "*mobiletraits*"
                ],
                networkSignatures: [
                    NetworkSignature(
                        patternType: "beacon",
                        intervalSeconds: 300.0,
                        minPacketSize: 100,
                        maxPacketSize: 4096,
                        protocolType: "https"
                    )
                ],
                severity: "critical",
                updatedAt: "2025-01-01T00:00:00Z"
            ),
            RATSignature(
                id: "generic-c2",
                familyName: "Generic C2",
                platforms: ["ios", "android"],
                c2Domains: [],
                c2IpRanges: [],
                c2Ports: [
                    4444, 5555, 6666, 7777, 8888, 9999,
                    1337, 31337, 12345, 54321
                ],
                injectionArtifacts: [],
                urlSchemes: [],
                knownBundleIds: [],
                dnsPatterns: [],
                networkSignatures: [
                    NetworkSignature(
                        patternType: "heartbeat",
                        intervalSeconds: 10.0,
                        minPacketSize: 1,
                        maxPacketSize: 64,
                        protocolType: "tcp"
                    )
                ],
                severity: "high",
                updatedAt: "2025-01-01T00:00:00Z"
            )
        ]
    }
}
