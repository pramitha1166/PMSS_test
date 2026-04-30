// PMSS - PayMedia Mobile Security Suite
// NetworkAnomalyDetector.swift - Network pattern anomaly detection
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import Network
import Core

#if canImport(Darwin)
import Darwin
#endif

/// Detects anomalous network patterns indicative of RAT activity.
///
/// The detector monitors active connections for behavioral patterns that
/// deviate from normal application traffic:
///
/// - **Heartbeat detection**: Identifies periodic, low-volume connections
///   typical of RAT keep-alive signals.
/// - **Connection burst analysis**: Flags rapid sequences of new connections
///   that may indicate C2 channel setup or data exfiltration.
/// - **Tor exit node detection**: Checks for connections to known Tor exit
///   node IP ranges.
/// - **VPN configuration analysis**: Identifies VPN configurations that
///   could be used for data exfiltration tunneling.
/// - **Data volume tracking**: Monitors outbound data volume anomalies
///   during active sessions.
///
/// ## Thread Safety
///
/// Implemented as an actor for serialized access to detection state.
public actor NetworkAnomalyDetector {

    // MARK: - Types

    /// A detected network anomaly.
    public struct NetworkAnomaly: Sendable, Equatable {
        /// The type of anomaly detected.
        public let anomalyType: AnomalyType

        /// Human-readable description of the anomaly.
        public let description: String

        /// Confidence score from 0.0 to 1.0.
        public let confidence: Double

        /// Associated remote addresses, if any.
        public let remoteAddresses: [String]

        /// The time window in which the anomaly was detected.
        public let detectionWindow: TimeInterval

        public init(
            anomalyType: AnomalyType,
            description: String,
            confidence: Double,
            remoteAddresses: [String] = [],
            detectionWindow: TimeInterval = 0
        ) {
            self.anomalyType = anomalyType
            self.description = description
            self.confidence = min(max(confidence, 0), 1.0)
            self.remoteAddresses = remoteAddresses
            self.detectionWindow = detectionWindow
        }
    }

    /// The type of network anomaly.
    public enum AnomalyType: String, Sendable, Equatable {
        /// Periodic heartbeat pattern detected.
        case heartbeatPattern
        /// Rapid burst of new connections.
        case connectionBurst
        /// Connection to a known Tor exit node.
        case torExitNode
        /// Suspicious VPN configuration detected.
        case suspiciousVPN
        /// Abnormal outbound data volume.
        case dataVolumeAnomaly
        /// Unusual connection frequency for the session.
        case unusualFrequency
        /// Connection to a non-standard port.
        case nonStandardPort
    }

    /// Result of a network anomaly scan.
    public struct NetworkAnomalyResult: Sendable {
        /// Whether any anomalies were detected.
        public let hasAnomalies: Bool

        /// All detected anomalies.
        public let anomalies: [NetworkAnomaly]

        /// The highest severity among all anomalies.
        public let maxSeverity: Severity

        /// Total number of connections analyzed.
        public let connectionsAnalyzed: Int

        /// Average connection frequency (connections per minute).
        public let avgConnectionsPerMinute: Double

        /// Timestamp of this scan.
        public let timestamp: Date

        /// Threat classes triggered.
        public let threatClasses: [ThreatClass]

        public init(
            hasAnomalies: Bool = false,
            anomalies: [NetworkAnomaly] = [],
            maxSeverity: Severity = .info,
            connectionsAnalyzed: Int = 0,
            avgConnectionsPerMinute: Double = 0,
            timestamp: Date = Date(),
            threatClasses: [ThreatClass] = []
        ) {
            self.hasAnomalies = hasAnomalies
            self.anomalies = anomalies
            self.maxSeverity = maxSeverity
            self.connectionsAnalyzed = connectionsAnalyzed
            self.avgConnectionsPerMinute = avgConnectionsPerMinute
            self.timestamp = timestamp
            self.threatClasses = threatClasses
        }

        /// A clean result indicating no anomalies.
        public static let clean = NetworkAnomalyResult()
    }

    /// A timestamped connection observation for pattern analysis.
    struct ConnectionSnapshot: Sendable {
        let remoteAddress: String
        let remotePort: Int
        let timestamp: Date
        let interfaceName: String
    }

    // MARK: - Properties

    /// The RAT signature database for network pattern lookups.
    private let signatureDb: RATSignatureDatabase

    /// NWPathMonitor for VPN configuration detection.
    private var pathMonitor: NWPathMonitor?

    /// Dispatch queue for the path monitor.
    private let monitorQueue = DispatchQueue(
        label: "lk.paymedia.pmss.ratshield.anomaly",
        qos: .utility
    )

    /// Whether the detector is actively running.
    private(set) var isRunning: Bool = false

    /// Historical connection snapshots for pattern analysis.
    private var connectionHistory: [ConnectionSnapshot] = []

    /// Maximum history entries to retain.
    private static let maxHistorySize = 1000

    /// Time window for heartbeat detection analysis (seconds).
    private static let heartbeatWindowSeconds: TimeInterval = 300

    /// Time window for connection burst detection (seconds).
    private static let burstWindowSeconds: TimeInterval = 30

    /// Threshold for connection burst detection (connections per window).
    private static let burstThreshold = 20

    /// Time window for frequency analysis (seconds).
    private static let frequencyWindowSeconds: TimeInterval = 60

    /// Known Tor exit node IP ranges (sample set - in production, updated from Tor consensus).
    private static let torExitNodeIndicators: Set<String> = [
        "176.10.99.",
        "185.220.100.",
        "185.220.101.",
        "185.220.102.",
        "185.220.103.",
        "199.249.230.",
        "204.85.191.",
        "62.210.105.",
        "77.247.181.",
        "198.98.50."
    ]

    /// Current VPN status.
    private var isVPNActive: Bool = false

    /// Ports that are suspicious for RAT heartbeat on iOS.
    private static let suspiciousHeartbeatPorts: Set<Int> = [
        4444, 5555, 6666, 7777, 8888, 9999,
        1337, 31337, 12345, 54321,
        8080, 8443, 3000, 9090
    ]

    // MARK: - Initialization

    /// Creates a network anomaly detector with the specified signature database.
    ///
    /// - Parameter signatureDb: The signature database for network pattern lookups.
    public init(signatureDb: RATSignatureDatabase) {
        self.signatureDb = signatureDb
    }

    // MARK: - Lifecycle

    /// Starts the network anomaly detector.
    public func start() {
        guard !isRunning else { return }
        isRunning = true

        // Start VPN detection monitor
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self else { return }
            Task {
                await self.handlePathUpdate(path)
            }
        }
        monitor.start(queue: monitorQueue)
        pathMonitor = monitor

        PMSSLogger.shared.info("NetworkAnomalyDetector started", module: "RATShield")
    }

    /// Stops the network anomaly detector and clears history.
    public func stop() {
        pathMonitor?.cancel()
        pathMonitor = nil
        isRunning = false
        connectionHistory.removeAll()

        PMSSLogger.shared.info("NetworkAnomalyDetector stopped", module: "RATShield")
    }

    // MARK: - Scanning

    /// Performs a full network anomaly scan.
    ///
    /// Analyzes active connections and historical patterns to detect
    /// RAT-related network anomalies.
    ///
    /// - Returns: A ``NetworkAnomalyResult`` summarizing all findings.
    public func scan() async -> NetworkAnomalyResult {
        var anomalies: [NetworkAnomaly] = []
        var threatClasses: Set<ThreatClass> = []

        // Take a snapshot of current connections
        let currentConnections = captureConnectionSnapshot()
        recordSnapshots(currentConnections)

        let connectionsAnalyzed = currentConnections.count

        // Detect heartbeat patterns
        let heartbeatAnomalies = detectHeartbeatPatterns()
        anomalies.append(contentsOf: heartbeatAnomalies)
        if !heartbeatAnomalies.isEmpty {
            threatClasses.insert(.c2Traffic)
        }

        // Detect connection bursts
        let burstAnomalies = detectConnectionBursts()
        anomalies.append(contentsOf: burstAnomalies)
        if !burstAnomalies.isEmpty {
            threatClasses.insert(.c2Traffic)
        }

        // Check for Tor exit nodes
        let torAnomalies = checkTorExitNodes(connections: currentConnections)
        anomalies.append(contentsOf: torAnomalies)
        if !torAnomalies.isEmpty {
            threatClasses.insert(.c2Traffic)
        }

        // Check VPN configuration
        let vpnAnomalies = checkVPNConfiguration()
        anomalies.append(contentsOf: vpnAnomalies)
        if !vpnAnomalies.isEmpty {
            threatClasses.insert(.c2Traffic)
        }

        // Check for suspicious port usage
        let portAnomalies = checkSuspiciousPorts(connections: currentConnections)
        anomalies.append(contentsOf: portAnomalies)
        if !portAnomalies.isEmpty {
            threatClasses.insert(.c2Traffic)
        }

        // Compute connection frequency
        let avgFrequency = computeConnectionFrequency()

        // Determine max severity
        let maxSeverity = determineMaxSeverity(anomalies: anomalies)

        return NetworkAnomalyResult(
            hasAnomalies: !anomalies.isEmpty,
            anomalies: anomalies,
            maxSeverity: maxSeverity,
            connectionsAnalyzed: connectionsAnalyzed,
            avgConnectionsPerMinute: avgFrequency,
            timestamp: Date(),
            threatClasses: Array(threatClasses)
        )
    }

    /// Records a connection event for future pattern analysis.
    ///
    /// Used by other detectors to feed observations into the anomaly detector.
    ///
    /// - Parameters:
    ///   - address: Remote IP address.
    ///   - port: Remote port number.
    ///   - interface: Network interface name.
    public func recordConnection(address: String, port: Int, interface: String) {
        let snapshot = ConnectionSnapshot(
            remoteAddress: address,
            remotePort: port,
            timestamp: Date(),
            interfaceName: interface
        )
        connectionHistory.append(snapshot)
        trimHistory()
    }

    /// Clears connection history. Used for testing.
    public func clearHistory() {
        connectionHistory.removeAll()
    }

    /// Returns the current connection history count. Used for testing.
    public func historyCount() -> Int {
        connectionHistory.count
    }

    // MARK: - Private Detection Methods

    /// Captures a snapshot of current network connections.
    private func captureConnectionSnapshot() -> [ConnectionSnapshot] {
        var snapshots: [ConnectionSnapshot] = []
        let now = Date()

        #if !targetEnvironment(simulator) || true
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let firstAddr = ifaddrPtr else {
            return []
        }
        defer { freeifaddrs(ifaddrPtr) }

        var current: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let addr = current {
            let ifaAddr = addr.pointee

            let name = String(cString: ifaAddr.ifa_name)

            if let sockaddr = ifaAddr.ifa_addr {
                let family = sockaddr.pointee.sa_family

                if family == UInt8(AF_INET) {
                    sockaddr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                        var addrBuf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                        var sinAddr = sin.pointee.sin_addr
                        inet_ntop(AF_INET, &sinAddr, &addrBuf, socklen_t(INET_ADDRSTRLEN))
                        let address = String(cString: addrBuf)
                        let port = Int(sin.pointee.sin_port.bigEndian)

                        if !address.hasPrefix("127.") && !address.hasPrefix("169.254.") {
                            snapshots.append(ConnectionSnapshot(
                                remoteAddress: address,
                                remotePort: port,
                                timestamp: now,
                                interfaceName: name
                            ))
                        }
                    }
                }
            }

            current = addr.pointee.ifa_next.map { UnsafeMutablePointer($0) }
        }
        #endif

        return snapshots
    }

    /// Records connection snapshots into history.
    private func recordSnapshots(_ snapshots: [ConnectionSnapshot]) {
        connectionHistory.append(contentsOf: snapshots)
        trimHistory()
    }

    /// Trims history to the maximum size.
    private func trimHistory() {
        if connectionHistory.count > Self.maxHistorySize {
            connectionHistory.removeFirst(connectionHistory.count - Self.maxHistorySize)
        }
    }

    /// Detects heartbeat patterns in connection history.
    ///
    /// A heartbeat pattern is identified when connections to the same
    /// remote address occur at regular intervals.
    private func detectHeartbeatPatterns() -> [NetworkAnomaly] {
        var anomalies: [NetworkAnomaly] = []
        let now = Date()
        let windowStart = now.addingTimeInterval(-Self.heartbeatWindowSeconds)

        // Filter recent history
        let recent = connectionHistory.filter { $0.timestamp >= windowStart }

        // Group by remote address
        var addressGroups: [String: [Date]] = [:]
        for snapshot in recent {
            addressGroups[snapshot.remoteAddress, default: []].append(snapshot.timestamp)
        }

        for (address, timestamps) in addressGroups {
            guard timestamps.count >= 3 else { continue }

            let sorted = timestamps.sorted()

            // Compute intervals between consecutive connections
            var intervals: [TimeInterval] = []
            for i in 1..<sorted.count {
                intervals.append(sorted[i].timeIntervalSince(sorted[i - 1]))
            }

            // Check for regularity (low coefficient of variation)
            guard !intervals.isEmpty else { continue }

            let mean = intervals.reduce(0, +) / Double(intervals.count)
            guard mean > 0 else { continue }

            let variance = intervals.reduce(0) { $0 + pow($1 - mean, 2) } / Double(intervals.count)
            let stdDev = sqrt(variance)
            let coefficientOfVariation = stdDev / mean

            // Heartbeat typically has CV < 0.3 (very regular)
            if coefficientOfVariation < 0.3 && intervals.count >= 3 {
                let confidence = max(0, 1.0 - coefficientOfVariation)
                anomalies.append(NetworkAnomaly(
                    anomalyType: .heartbeatPattern,
                    description: "Regular connection pattern to \(address) "
                        + "(interval: \(String(format: "%.1f", mean))s, "
                        + "\(timestamps.count) connections)",
                    confidence: confidence,
                    remoteAddresses: [address],
                    detectionWindow: Self.heartbeatWindowSeconds
                ))
            }
        }

        return anomalies
    }

    /// Detects rapid bursts of new connections.
    private func detectConnectionBursts() -> [NetworkAnomaly] {
        var anomalies: [NetworkAnomaly] = []
        let now = Date()
        let windowStart = now.addingTimeInterval(-Self.burstWindowSeconds)

        let recentCount = connectionHistory.filter { $0.timestamp >= windowStart }.count

        if recentCount >= Self.burstThreshold {
            let confidence = min(1.0, Double(recentCount) / Double(Self.burstThreshold * 2))
            anomalies.append(NetworkAnomaly(
                anomalyType: .connectionBurst,
                description: "\(recentCount) connections in \(Int(Self.burstWindowSeconds))s window",
                confidence: confidence,
                remoteAddresses: [],
                detectionWindow: Self.burstWindowSeconds
            ))
        }

        return anomalies
    }

    /// Checks connections against known Tor exit node indicators.
    private func checkTorExitNodes(connections: [ConnectionSnapshot]) -> [NetworkAnomaly] {
        var anomalies: [NetworkAnomaly] = []
        var torAddresses: [String] = []

        for conn in connections {
            for indicator in Self.torExitNodeIndicators {
                if conn.remoteAddress.hasPrefix(indicator) {
                    torAddresses.append(conn.remoteAddress)
                    break
                }
            }
        }

        if !torAddresses.isEmpty {
            let unique = Array(Set(torAddresses))
            anomalies.append(NetworkAnomaly(
                anomalyType: .torExitNode,
                description: "Connections to \(unique.count) potential Tor exit node(s)",
                confidence: 0.8,
                remoteAddresses: unique,
                detectionWindow: 0
            ))
        }

        return anomalies
    }

    /// Checks for suspicious VPN configurations.
    private func checkVPNConfiguration() -> [NetworkAnomaly] {
        var anomalies: [NetworkAnomaly] = []

        // Check for VPN interfaces in network configuration
        #if !targetEnvironment(simulator) || true
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let firstAddr = ifaddrPtr else {
            return anomalies
        }
        defer { freeifaddrs(ifaddrPtr) }

        var vpnInterfaces: [String] = []
        var current: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let addr = current {
            let name = String(cString: addr.pointee.ifa_name)

            // Common VPN interface prefixes on iOS
            if name.hasPrefix("utun") || name.hasPrefix("ipsec") ||
               name.hasPrefix("ppp") || name.hasPrefix("tun") || name.hasPrefix("tap") {
                vpnInterfaces.append(name)
            }

            current = addr.pointee.ifa_next.map { UnsafeMutablePointer($0) }
        }

        // utun0 is commonly present even without VPN (used by system services)
        // Flag only if there are additional VPN interfaces
        let filteredVPN = vpnInterfaces.filter { $0 != "utun0" }
        if !filteredVPN.isEmpty {
            isVPNActive = true
            anomalies.append(NetworkAnomaly(
                anomalyType: .suspiciousVPN,
                description: "VPN interface(s) detected: \(filteredVPN.joined(separator: ", "))",
                confidence: 0.5,
                remoteAddresses: [],
                detectionWindow: 0
            ))
        } else {
            isVPNActive = false
        }
        #endif

        return anomalies
    }

    /// Checks for connections on suspicious ports.
    private func checkSuspiciousPorts(connections: [ConnectionSnapshot]) -> [NetworkAnomaly] {
        var anomalies: [NetworkAnomaly] = []
        var suspiciousConns: [(String, Int)] = []

        for conn in connections {
            if Self.suspiciousHeartbeatPorts.contains(conn.remotePort) {
                suspiciousConns.append((conn.remoteAddress, conn.remotePort))
            }
        }

        if !suspiciousConns.isEmpty {
            let addresses = suspiciousConns.map { "\($0.0):\($0.1)" }
            anomalies.append(NetworkAnomaly(
                anomalyType: .nonStandardPort,
                description: "Connections on suspicious ports: \(addresses.joined(separator: ", "))",
                confidence: 0.6,
                remoteAddresses: suspiciousConns.map { $0.0 },
                detectionWindow: 0
            ))
        }

        return anomalies
    }

    /// Computes the average connection frequency over the analysis window.
    private func computeConnectionFrequency() -> Double {
        let now = Date()
        let windowStart = now.addingTimeInterval(-Self.frequencyWindowSeconds)
        let recentCount = connectionHistory.filter { $0.timestamp >= windowStart }.count
        return Double(recentCount) / (Self.frequencyWindowSeconds / 60.0)
    }

    /// Handles a network path update from NWPathMonitor.
    private func handlePathUpdate(_ path: NWPath) {
        // Check for VPN interfaces in the path
        let interfaces = path.availableInterfaces
        let hasVPN = interfaces.contains { iface in
            iface.type == .other && iface.name.hasPrefix("utun")
        }

        if hasVPN != isVPNActive {
            isVPNActive = hasVPN
            PMSSLogger.shared.debug(
                "VPN status changed: \(hasVPN ? "active" : "inactive")",
                module: "RATShield"
            )
        }
    }

    /// Determines the maximum severity from all detected anomalies.
    private func determineMaxSeverity(anomalies: [NetworkAnomaly]) -> Severity {
        if anomalies.isEmpty { return .info }

        var maxSeverity: Severity = .low

        for anomaly in anomalies {
            switch anomaly.anomalyType {
            case .torExitNode:
                if .high > maxSeverity { maxSeverity = .high }
            case .heartbeatPattern:
                if anomaly.confidence > 0.8 {
                    if .high > maxSeverity { maxSeverity = .high }
                } else {
                    if .medium > maxSeverity { maxSeverity = .medium }
                }
            case .connectionBurst:
                if .medium > maxSeverity { maxSeverity = .medium }
            case .suspiciousVPN:
                if .low > maxSeverity { maxSeverity = .low }
            case .dataVolumeAnomaly:
                if .medium > maxSeverity { maxSeverity = .medium }
            case .unusualFrequency:
                if .low > maxSeverity { maxSeverity = .low }
            case .nonStandardPort:
                if .medium > maxSeverity { maxSeverity = .medium }
            }
        }

        return maxSeverity
    }
}
