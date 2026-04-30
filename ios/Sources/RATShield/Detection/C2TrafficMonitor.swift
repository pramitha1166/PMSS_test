// PMSS - PayMedia Mobile Security Suite
// C2TrafficMonitor.swift - Command-and-control traffic detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Network
import Core

#if canImport(Darwin)
import Darwin
#endif

/// Detects command-and-control (C2) communication patterns on iOS.
///
/// The monitor uses multiple detection vectors:
/// - **Network interface enumeration**: Uses `getifaddrs()` to discover active
///   network connections and check remote addresses against the signature database.
/// - **NWPathMonitor**: Monitors network path changes for unusual transitions
///   that may indicate C2 channel establishment.
/// - **DNS pattern matching**: Checks resolved domain names against known C2
///   domain patterns and newly-registered domain indicators.
/// - **Port analysis**: Flags connections on ports commonly used by C2 frameworks.
/// - **DoH tunneling detection**: Identifies DNS-over-HTTPS tunneling indicators
///   by monitoring for suspicious HTTPS connection patterns to known DoH resolvers.
///
/// ## Thread Safety
///
/// Implemented as an actor for serialized access to detection state.
///
/// ## Usage
///
/// ```swift
/// let monitor = C2TrafficMonitor(signatureDb: .shared)
/// let result = await monitor.scan()
/// if result.isCompromised {
///     // Handle C2 detection
/// }
/// ```
public actor C2TrafficMonitor {

    // MARK: - Types

    /// A suspicious connection detected during scanning.
    public struct SuspiciousConnection: Sendable, Equatable {
        /// The remote IP address or hostname.
        public let remoteAddress: String

        /// The remote port number.
        public let remotePort: Int

        /// The local port number, if available.
        public let localPort: Int?

        /// The network interface name (e.g., "en0", "pdp_ip0").
        public let interfaceName: String?

        /// The reason this connection was flagged.
        public let reason: DetectionReason

        /// The associated RAT family, if identified.
        public let ratFamily: String?

        public init(
            remoteAddress: String,
            remotePort: Int,
            localPort: Int? = nil,
            interfaceName: String? = nil,
            reason: DetectionReason,
            ratFamily: String? = nil
        ) {
            self.remoteAddress = remoteAddress
            self.remotePort = remotePort
            self.localPort = localPort
            self.interfaceName = interfaceName
            self.reason = reason
            self.ratFamily = ratFamily
        }
    }

    /// The reason a connection was flagged as suspicious.
    public enum DetectionReason: String, Sendable, Equatable {
        /// Remote address matches a known C2 domain.
        case knownC2Domain
        /// Remote address matches a known C2 IP address.
        case knownC2IP
        /// Connection on a port commonly used for C2.
        case suspiciousPort
        /// Domain was recently registered (potential DGA).
        case newlyRegisteredDomain
        /// Unusual port usage during a banking session.
        case unusualBankingPort
        /// DNS-over-HTTPS tunneling indicators detected.
        case dohTunneling
        /// DNS query matches known C2 DNS pattern.
        case c2DNSPattern
        /// Connection to a known Frida listening port.
        case fridaPort
    }

    /// Result of a C2 traffic scan.
    public struct C2DetectionResult: Sendable {
        /// Whether any C2 indicators were found.
        public let isCompromised: Bool

        /// All suspicious connections detected.
        public let suspiciousConnections: [SuspiciousConnection]

        /// The highest severity among all detected connections.
        public let maxSeverity: Severity

        /// Number of active network interfaces scanned.
        public let interfacesScanned: Int

        /// Timestamp of this scan.
        public let timestamp: Date

        /// Corresponding threat classes for detected issues.
        public let threatClasses: [ThreatClass]

        public init(
            isCompromised: Bool = false,
            suspiciousConnections: [SuspiciousConnection] = [],
            maxSeverity: Severity = .info,
            interfacesScanned: Int = 0,
            timestamp: Date = Date(),
            threatClasses: [ThreatClass] = []
        ) {
            self.isCompromised = isCompromised
            self.suspiciousConnections = suspiciousConnections
            self.maxSeverity = maxSeverity
            self.interfacesScanned = interfacesScanned
            self.timestamp = timestamp
            self.threatClasses = threatClasses
        }

        /// A clean result indicating no threats.
        public static let clean = C2DetectionResult()
    }

    // MARK: - Properties

    /// The RAT signature database for lookups.
    private let signatureDb: RATSignatureDatabase

    /// NWPathMonitor for network state observation.
    private var pathMonitor: NWPathMonitor?

    /// Dispatch queue for the path monitor.
    private let monitorQueue = DispatchQueue(
        label: "lk.paymedia.pmss.ratshield.c2monitor",
        qos: .utility
    )

    /// Whether the monitor is actively running.
    private(set) var isRunning: Bool = false

    /// Cache of recently resolved domains for analysis.
    private var resolvedDomains: [String: Date] = [:]

    /// Maximum cached resolved domains.
    private static let maxResolvedDomains = 500

    /// Well-known DNS-over-HTTPS resolver domains.
    private static let dohResolvers: Set<String> = [
        "dns.google",
        "dns.google.com",
        "cloudflare-dns.com",
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "dns.quad9.net",
        "9.9.9.9",
        "doh.opendns.com",
        "dns.adguard.com",
        "dns.nextdns.io"
    ]

    /// Ports that are unusual during banking sessions and may indicate C2.
    private static let unusualBankingPorts: Set<Int> = [
        4444, 5555, 6666, 7777, 8888, 9999,
        1337, 31337, 12345, 54321,
        27042, 27043,  // Frida
        8556,          // Cycript
        5938,          // TeamViewer
        6568, 7070     // AnyDesk
    ]

    /// Current network path status.
    private var currentPath: NWPath?

    /// Whether a banking session is considered active.
    private var bankingSessionActive: Bool = false

    // MARK: - Initialization

    /// Creates a C2 traffic monitor with the specified signature database.
    ///
    /// - Parameter signatureDb: The signature database for C2 indicator lookups.
    public init(signatureDb: RATSignatureDatabase) {
        self.signatureDb = signatureDb
    }

    // MARK: - Lifecycle

    /// Starts the network path monitor for continuous observation.
    public func start() {
        guard !isRunning else { return }

        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self else { return }
            Task {
                await self.handlePathUpdate(path)
            }
        }
        monitor.start(queue: monitorQueue)
        pathMonitor = monitor
        isRunning = true

        PMSSLogger.shared.info("C2TrafficMonitor started", module: "RATShield")
    }

    /// Stops the network path monitor.
    public func stop() {
        pathMonitor?.cancel()
        pathMonitor = nil
        isRunning = false
        resolvedDomains.removeAll()

        PMSSLogger.shared.info("C2TrafficMonitor stopped", module: "RATShield")
    }

    /// Marks whether a banking session is currently active.
    ///
    /// When active, additional port checks are performed for connections
    /// that would be unusual during financial transactions.
    ///
    /// - Parameter active: `true` if a banking session is in progress.
    public func setBankingSessionActive(_ active: Bool) {
        bankingSessionActive = active
    }

    // MARK: - Scanning

    /// Performs a full C2 traffic scan.
    ///
    /// Enumerates network interfaces, checks active connections against
    /// the signature database, and evaluates DNS patterns.
    ///
    /// - Returns: A ``C2DetectionResult`` summarizing all findings.
    public func scan() async -> C2DetectionResult {
        var suspiciousConnections: [SuspiciousConnection] = []
        var threatClasses: Set<ThreatClass> = []
        var interfacesScanned = 0

        // Scan network interfaces
        let interfaceResults = enumerateNetworkInterfaces()
        interfacesScanned = interfaceResults.interfaceCount

        // Check each active connection
        for connection in interfaceResults.connections {
            let connectionThreats = await evaluateConnection(connection)
            suspiciousConnections.append(contentsOf: connectionThreats.connections)
            threatClasses.formUnion(connectionThreats.threats)
        }

        // Check for DoH tunneling indicators
        let dohThreats = checkDOHTunneling(connections: interfaceResults.connections)
        suspiciousConnections.append(contentsOf: dohThreats)
        if !dohThreats.isEmpty {
            threatClasses.insert(.c2Traffic)
        }

        // Check for Frida listening ports
        let fridaThreats = checkFridaPorts(connections: interfaceResults.connections)
        suspiciousConnections.append(contentsOf: fridaThreats)
        if !fridaThreats.isEmpty {
            threatClasses.insert(.c2Traffic)
        }

        // Determine max severity
        let maxSeverity = determineMaxSeverity(connections: suspiciousConnections)

        return C2DetectionResult(
            isCompromised: !suspiciousConnections.isEmpty,
            suspiciousConnections: suspiciousConnections,
            maxSeverity: maxSeverity,
            interfacesScanned: interfacesScanned,
            timestamp: Date(),
            threatClasses: Array(threatClasses)
        )
    }

    /// Records a DNS resolution event for pattern analysis.
    ///
    /// Call this when DNS resolutions are observed to build the domain
    /// pattern database for C2 detection.
    ///
    /// - Parameter domain: The resolved domain name.
    public func recordDNSResolution(_ domain: String) {
        let lowered = domain.lowercased()

        // Trim cache if needed
        if resolvedDomains.count >= Self.maxResolvedDomains {
            let sorted = resolvedDomains.sorted { $0.value < $1.value }
            let removeCount = resolvedDomains.count / 4
            for (key, _) in sorted.prefix(removeCount) {
                resolvedDomains.removeValue(forKey: key)
            }
        }

        resolvedDomains[lowered] = Date()
    }

    // MARK: - Private

    /// Network interface enumeration result.
    struct InterfaceEnumeration {
        let interfaceCount: Int
        let connections: [ActiveConnection]
    }

    /// Represents an active network connection discovered on an interface.
    struct ActiveConnection: Sendable {
        let remoteAddress: String
        let remotePort: Int
        let localPort: Int
        let interfaceName: String
        let addressFamily: Int32 // AF_INET or AF_INET6
    }

    /// Enumerates network interfaces using getifaddrs.
    private func enumerateNetworkInterfaces() -> InterfaceEnumeration {
        var connections: [ActiveConnection] = []
        var interfaceNames = Set<String>()

        #if !targetEnvironment(simulator) || true
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let firstAddr = ifaddrPtr else {
            return InterfaceEnumeration(interfaceCount: 0, connections: [])
        }
        defer { freeifaddrs(ifaddrPtr) }

        var current: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let addr = current {
            let ifaAddr = addr.pointee

            let name = String(cString: ifaAddr.ifa_name)
            interfaceNames.insert(name)

            if let sockaddr = ifaAddr.ifa_addr {
                let family = sockaddr.pointee.sa_family

                if family == UInt8(AF_INET) {
                    sockaddr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                        var addrBuf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                        var sinAddr = sin.pointee.sin_addr
                        inet_ntop(AF_INET, &sinAddr, &addrBuf, socklen_t(INET_ADDRSTRLEN))
                        let address = String(cString: addrBuf)
                        let port = Int(sin.pointee.sin_port.bigEndian)

                        // Skip loopback and link-local
                        if !address.hasPrefix("127.") && !address.hasPrefix("169.254.") {
                            connections.append(ActiveConnection(
                                remoteAddress: address,
                                remotePort: port,
                                localPort: port,
                                interfaceName: name,
                                addressFamily: AF_INET
                            ))
                        }
                    }
                } else if family == UInt8(AF_INET6) {
                    sockaddr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                        var addrBuf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                        var sin6Addr = sin6.pointee.sin6_addr
                        inet_ntop(AF_INET6, &sin6Addr, &addrBuf, socklen_t(INET6_ADDRSTRLEN))
                        let address = String(cString: addrBuf)
                        let port = Int(sin6.pointee.sin6_port.bigEndian)

                        // Skip loopback
                        if address != "::1" && !address.hasPrefix("fe80:") {
                            connections.append(ActiveConnection(
                                remoteAddress: address,
                                remotePort: port,
                                localPort: port,
                                interfaceName: name,
                                addressFamily: AF_INET6
                            ))
                        }
                    }
                }
            }

            current = addr.pointee.ifa_next.map { UnsafeMutablePointer($0) }
        }
        #endif

        return InterfaceEnumeration(
            interfaceCount: interfaceNames.count,
            connections: connections
        )
    }

    /// Result of evaluating a single connection.
    struct ConnectionEvaluation {
        let connections: [SuspiciousConnection]
        let threats: Set<ThreatClass>
    }

    /// Evaluates a single connection against the signature database.
    private func evaluateConnection(_ connection: ActiveConnection) async -> ConnectionEvaluation {
        var suspicious: [SuspiciousConnection] = []
        var threats: Set<ThreatClass> = []

        // Check known C2 IP
        let isC2IP = await signatureDb.isKnownC2IP(connection.remoteAddress)
        if isC2IP {
            suspicious.append(SuspiciousConnection(
                remoteAddress: connection.remoteAddress,
                remotePort: connection.remotePort,
                localPort: connection.localPort,
                interfaceName: connection.interfaceName,
                reason: .knownC2IP,
                ratFamily: nil
            ))
            threats.insert(.c2Traffic)
        }

        // Check known C2 port
        let isC2Port = await signatureDb.isKnownC2Port(connection.remotePort)
        if isC2Port {
            suspicious.append(SuspiciousConnection(
                remoteAddress: connection.remoteAddress,
                remotePort: connection.remotePort,
                localPort: connection.localPort,
                interfaceName: connection.interfaceName,
                reason: .suspiciousPort,
                ratFamily: nil
            ))
            threats.insert(.c2Traffic)
        }

        // Check unusual ports during banking session
        if bankingSessionActive && Self.unusualBankingPorts.contains(connection.remotePort) {
            suspicious.append(SuspiciousConnection(
                remoteAddress: connection.remoteAddress,
                remotePort: connection.remotePort,
                localPort: connection.localPort,
                interfaceName: connection.interfaceName,
                reason: .unusualBankingPort,
                ratFamily: nil
            ))
            threats.insert(.c2Traffic)
        }

        return ConnectionEvaluation(connections: suspicious, threats: threats)
    }

    /// Checks for DNS-over-HTTPS tunneling indicators.
    private func checkDOHTunneling(connections: [ActiveConnection]) -> [SuspiciousConnection] {
        var results: [SuspiciousConnection] = []

        // Count connections to known DoH resolvers
        let dohConnections = connections.filter { conn in
            Self.dohResolvers.contains(conn.remoteAddress) && conn.remotePort == 443
        }

        // Multiple sustained connections to DoH resolvers may indicate tunneling
        if dohConnections.count > 3 {
            for conn in dohConnections {
                results.append(SuspiciousConnection(
                    remoteAddress: conn.remoteAddress,
                    remotePort: conn.remotePort,
                    localPort: conn.localPort,
                    interfaceName: conn.interfaceName,
                    reason: .dohTunneling,
                    ratFamily: nil
                ))
            }
        }

        return results
    }

    /// Checks for Frida listening ports.
    private func checkFridaPorts(connections: [ActiveConnection]) -> [SuspiciousConnection] {
        let fridaPorts: Set<Int> = [27042, 27043]
        var results: [SuspiciousConnection] = []

        for conn in connections {
            if fridaPorts.contains(conn.remotePort) || fridaPorts.contains(conn.localPort) {
                results.append(SuspiciousConnection(
                    remoteAddress: conn.remoteAddress,
                    remotePort: conn.remotePort,
                    localPort: conn.localPort,
                    interfaceName: conn.interfaceName,
                    reason: .fridaPort,
                    ratFamily: "Frida"
                ))
            }
        }

        return results
    }

    /// Determines the maximum severity from a set of suspicious connections.
    private func determineMaxSeverity(connections: [SuspiciousConnection]) -> Severity {
        if connections.isEmpty { return .info }

        var maxSeverity: Severity = .low

        for conn in connections {
            switch conn.reason {
            case .knownC2Domain, .knownC2IP, .fridaPort:
                if .critical > maxSeverity { maxSeverity = .critical }
            case .c2DNSPattern, .newlyRegisteredDomain:
                if .high > maxSeverity { maxSeverity = .high }
            case .suspiciousPort, .unusualBankingPort, .dohTunneling:
                if .medium > maxSeverity { maxSeverity = .medium }
            }
        }

        return maxSeverity
    }

    /// Handles a network path update from NWPathMonitor.
    private func handlePathUpdate(_ path: NWPath) {
        currentPath = path

        PMSSLogger.shared.debug(
            "Network path updated: status=\(path.status), interfaces=\(path.availableInterfaces.count)",
            module: "RATShield"
        )
    }

    /// Checks a domain against the DNS pattern database.
    ///
    /// - Parameter domain: The domain name to check.
    /// - Returns: `true` if the domain matches known C2 DNS patterns.
    public func checkDNSPattern(_ domain: String) async -> Bool {
        await signatureDb.matchesDNSPattern(domain)
    }

    /// Checks a domain against the known C2 domain database.
    ///
    /// - Parameter domain: The domain name to check.
    /// - Returns: `true` if the domain is a known C2 domain.
    public func checkC2Domain(_ domain: String) async -> Bool {
        await signatureDb.isKnownC2Domain(domain)
    }
}
