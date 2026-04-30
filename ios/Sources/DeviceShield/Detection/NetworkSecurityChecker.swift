// PMSS - PayMedia Mobile Security Suite
// NetworkSecurityChecker.swift - Network security posture assessment
// Copyright (c) 2025 PayMedia. All rights reserved.

import Foundation
import CFNetwork
import Network
import Core

/// Assesses the network security posture of the device for trust scoring.
///
/// Evaluates the current network connection type and VPN presence to
/// determine the security of the device's network configuration.
///
/// ## Scoring
///
/// | Condition                    | Score |
/// |------------------------------|-------|
/// | Cellular or VPN active       | 100   |
/// | Secured WiFi                 |  80   |
/// | Open WiFi, no VPN            |  30   |
///
/// ## Thread Safety
///
/// The checker uses `NWPathMonitor` for a one-shot assessment. Each check
/// creates a fresh monitor instance, making it safe for concurrent use.
public final class NetworkSecurityChecker: Sendable {

    // MARK: - Initialization

    /// Creates a new network security checker.
    public init() {}

    // MARK: - Proxy Detection

    /// Checks if an HTTP/HTTPS proxy is configured on the device.
    ///
    /// Attackers and pentesters use MITM proxies (Charles, Burp Suite, mitmproxy)
    /// to intercept app traffic. This checks the system proxy settings.
    ///
    /// - Returns: `true` if an HTTP or HTTPS proxy is configured.
    public func checkProxyConfiguration() -> Bool {
        guard let proxySettings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
            return false
        }

        if let httpProxy = proxySettings["HTTPProxy"] as? String, !httpProxy.isEmpty {
            return true
        }

        if let httpsProxy = proxySettings["HTTPSProxy"] as? String, !httpsProxy.isEmpty {
            return true
        }

        return false
    }

    // MARK: - Check

    /// Evaluates the current network security posture.
    ///
    /// Uses `NWPathMonitor` for a snapshot of the network path and inspects
    /// active network interfaces to determine connection type and VPN status.
    ///
    /// - Returns: A ``NetworkSecurityResult`` with the assessment.
    public func check() async -> NetworkSecurityResult {
        let snapshot = await captureNetworkSnapshot()

        let connectionType = snapshot.connectionType
        let vpnActive = snapshot.vpnActive

        let score: Int
        let details: String

        if connectionType == .cellular || vpnActive {
            score = 100
            if vpnActive {
                details = "VPN is active (\(connectionType.rawValue) connection)"
            } else {
                details = "Connected via cellular network"
            }
        } else if connectionType == .wifi {
            score = vpnActive ? 100 : 80
            details = "Connected via WiFi (secured)"
        } else if connectionType == .wifiUnsecured {
            score = 30
            details = "Connected via WiFi without VPN - potential security risk"
        } else if connectionType == .none {
            // No network - not a security risk per se, but notable
            score = 80
            details = "No active network connection"
        } else {
            score = 80
            details = "Connected via \(connectionType.rawValue)"
        }

        PMSSLogger.shared.debug(
            "Network security check: type=\(connectionType.rawValue), vpn=\(vpnActive) -> score \(score)",
            module: "DeviceShield"
        )

        return NetworkSecurityResult(
            score: score,
            connectionType: connectionType,
            vpnActive: vpnActive,
            details: details
        )
    }

    // MARK: - Private

    /// Captures a snapshot of the current network configuration.
    private func captureNetworkSnapshot() async -> NetworkSnapshot {
        await withCheckedContinuation { continuation in
            let monitor = NWPathMonitor()
            let queue = DispatchQueue(label: "lk.paymedia.pmss.deviceshield.network", qos: .utility)

            monitor.pathUpdateHandler = { path in
                monitor.cancel()

                let connectionType = Self.classifyConnection(path: path)
                let vpnActive = Self.detectVPN(path: path)

                continuation.resume(returning: NetworkSnapshot(
                    connectionType: connectionType,
                    vpnActive: vpnActive
                ))
            }

            monitor.start(queue: queue)
        }
    }

    /// Classifies the network connection type from an NWPath.
    private static func classifyConnection(path: NWPath) -> ConnectionType {
        guard path.status == .satisfied else {
            return .none
        }

        if path.usesInterfaceType(.cellular) {
            return .cellular
        }

        if path.usesInterfaceType(.wifi) {
            // We cannot directly determine if WiFi is open vs secured from NWPath.
            // Treat all WiFi as "secured" by default; a VPN check further refines scoring.
            return .wifi
        }

        if path.usesInterfaceType(.wiredEthernet) {
            return .ethernet
        }

        return .other
    }

    /// Detects VPN presence by checking for utun interfaces.
    private static func detectVPN(path: NWPath) -> Bool {
        // Check for utun interfaces (common for VPN tunnels)
        // NWPath does not expose interface names directly, so we
        // use the system network interface list.
        var hasVPN = false

        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else {
            return false
        }

        defer { freeifaddrs(ifaddr) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = ptr {
            let name = String(cString: current.pointee.ifa_name)

            // utun interfaces are typically VPN tunnels
            // ipsec interfaces are IPSec VPN tunnels
            // ppp interfaces are PPTP/L2TP VPN tunnels
            if name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("ppp") {
                // Verify the interface is up
                let flags = Int32(current.pointee.ifa_flags)
                if flags & IFF_UP != 0 && flags & IFF_RUNNING != 0 {
                    hasVPN = true
                    break
                }
            }

            ptr = current.pointee.ifa_next
        }

        return hasVPN
    }
}

// MARK: - Network Snapshot

/// A snapshot of the device's network configuration.
private struct NetworkSnapshot: Sendable {
    let connectionType: ConnectionType
    let vpnActive: Bool
}

// MARK: - Network Security Result

/// The result of a network security posture assessment.
public struct NetworkSecurityResult: Sendable {

    /// Trust score for the network security signal (0-100).
    public let score: Int

    /// The detected network connection type.
    public let connectionType: ConnectionType

    /// Whether a VPN tunnel is active.
    public let vpnActive: Bool

    /// Human-readable description of the assessment.
    public let details: String
}

// MARK: - Connection Type

/// The type of network connection detected.
public enum ConnectionType: String, Sendable {
    /// Cellular data connection.
    case cellular

    /// WiFi connection (assumed secured).
    case wifi

    /// WiFi connection known to be unsecured/open.
    case wifiUnsecured

    /// Wired Ethernet connection.
    case ethernet

    /// No active network connection.
    case none

    /// Other or unrecognized connection type.
    case other
}
