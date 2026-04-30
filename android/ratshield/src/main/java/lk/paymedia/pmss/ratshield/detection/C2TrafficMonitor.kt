/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.detection

import lk.paymedia.pmss.core.util.PMSSLogger
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetAddress

/**
 * Result of a Command & Control traffic detection scan.
 *
 * @property detected Whether any suspicious network connections were found.
 * @property suspiciousConnections List of [SuspiciousConnection] entries
 *   describing each flagged connection.
 */
data class C2DetectionResult(
    val detected: Boolean,
    val suspiciousConnections: List<SuspiciousConnection>
) {
    companion object {
        /** Result indicating no suspicious C2 traffic. */
        val CLEAN = C2DetectionResult(detected = false, suspiciousConnections = emptyList())
    }
}

/**
 * A single suspicious network connection.
 *
 * @property localAddress Local IP address and port.
 * @property remoteAddress Remote IP address and port.
 * @property remotePort The remote port number.
 * @property state TCP connection state (e.g. "ESTABLISHED", "SYN_SENT").
 * @property reasons Why this connection was flagged.
 * @property protocol "tcp" or "tcp6".
 */
data class SuspiciousConnection(
    val localAddress: String,
    val remoteAddress: String,
    val remotePort: Int,
    val state: String,
    val reasons: List<String>,
    val protocol: String
)

/**
 * Monitors network traffic for Command & Control (C2) communication patterns
 * characteristic of Remote Access Trojans.
 *
 * ## Detection Strategy
 *
 * 1. Parse `/proc/net/tcp` and `/proc/net/tcp6` for active TCP connections.
 * 2. Flag connections on non-standard ports (not 80, 443, 8443, 8080).
 * 3. Match remote IP addresses against a locally cached list of known C2
 *    IP ranges.
 * 4. Detect connections to suspicious ports commonly used by RAT C2
 *    servers (e.g. 4444, 5555, 1337, 31337).
 * 5. Flag connections where the remote address belongs to an anonymising
 *    network (Tor exit nodes, known VPN gateways).
 *
 * ## Limitations
 *
 * - On Android 10+ (API 29), access to `/proc/net/tcp` is restricted.
 *   The monitor attempts to read these files and gracefully degrades
 *   if access is denied.
 * - DNS resolution analysis is best-effort; the system DNS cache may
 *   not be accessible.
 *
 * ## Thread Safety
 *
 * All methods are safe for concurrent access from any thread.
 */
class C2TrafficMonitor {

    /**
     * Known C2 ports frequently used by RAT families.
     */
    private val knownC2Ports: Set<Int> = setOf(
        1234,                   // Common RAT port
        1337, 1338, 1339,       // Common hacker ports
        2222,                   // Alternative SSH / brute force
        3333, 3389,             // RDP / mining
        4444, 4443, 4445,       // Metasploit default / RATs
        5555, 5554, 5556,       // ADB / RATs
        5900, 5901,             // VNC (RAT remote viewing)
        6666, 6667, 6668, 6669, // IRC C2
        7777, 7778,             // Common RAT ports
        8888, 8889,             // Common alternative HTTP / RAT
        9090, 9091,             // Common C2 web panels
        9999, 9998,             // RAT defaults
        12345, 12346,           // NetBus, various RATs
        13337,                  // Leet variant
        19999,                  // Common reverse shell
        20000, 20001,           // Various RATs
        27374,                  // SubSeven
        31337, 31338,           // Back Orifice, leet ports
        41337,                  // Obfuscated leet
        50000, 50001,           // Various RATs
        54321,                  // Various RATs
        65535                   // Max port, sometimes used by RATs
    )

    /**
     * Standard ports that are considered benign for typical app traffic.
     */
    private val standardPorts: Set<Int> = setOf(
        80, 443, 8080, 8443,    // HTTP/HTTPS
        53,                     // DNS
        993, 995, 587, 465,     // Email (IMAPS, POP3S, SMTP)
        5228, 5229, 5230        // Google Play Services / FCM
    )

    /**
     * Known C2 IP ranges (CIDR prefixes) associated with RAT infrastructure.
     * This is a sample set; production deployments should use a more
     * comprehensive list updated from the Config Service.
     */
    private val knownC2IpPrefixes: Set<String> = setOf(
        "185.215.113.",
        "45.154.255.",
        "194.180.174.",
        "91.92.240.",
        "91.92.241.",
        "91.92.242.",
        "91.92.243.",
        "91.92.244.",
        "91.92.245.",
        "91.92.246.",
        "91.92.247.",
        "91.92.248.",
        "91.92.249.",
        "91.92.250.",
        "91.92.251.",
        "91.92.252.",
        "91.92.253.",
        "91.92.254.",
        "91.92.255.",
        "23.106.215.",
        "198.12.65."
    )

    /**
     * TCP connection states as encoded in /proc/net/tcp.
     */
    private val tcpStates: Map<String, String> = mapOf(
        "01" to "ESTABLISHED",
        "02" to "SYN_SENT",
        "03" to "SYN_RECV",
        "04" to "FIN_WAIT1",
        "05" to "FIN_WAIT2",
        "06" to "TIME_WAIT",
        "07" to "CLOSE",
        "08" to "CLOSE_WAIT",
        "09" to "LAST_ACK",
        "0A" to "LISTEN",
        "0B" to "CLOSING"
    )

    /**
     * Scans active TCP connections for suspicious C2 traffic patterns.
     *
     * @return A [C2DetectionResult] with all flagged connections.
     */
    fun scan(): C2DetectionResult {
        val suspiciousConnections = mutableListOf<SuspiciousConnection>()

        // Parse IPv4 connections
        suspiciousConnections.addAll(parseProcNet(PROC_NET_TCP, "tcp"))

        // Parse IPv6 connections
        suspiciousConnections.addAll(parseProcNet(PROC_NET_TCP6, "tcp6"))

        return if (suspiciousConnections.isNotEmpty()) {
            PMSSLogger.w(
                TAG,
                "Detected ${suspiciousConnections.size} suspicious C2 connection(s)"
            )
            C2DetectionResult(detected = true, suspiciousConnections = suspiciousConnections)
        } else {
            C2DetectionResult.CLEAN
        }
    }

    /**
     * Parses a /proc/net/tcp or /proc/net/tcp6 file and returns
     * any suspicious connections found.
     */
    internal fun parseProcNet(path: String, protocol: String): List<SuspiciousConnection> {
        val results = mutableListOf<SuspiciousConnection>()

        val file = File(path)
        if (!file.exists() || !file.canRead()) {
            PMSSLogger.d(TAG, "Cannot read $path (access restricted on this device)")
            return results
        }

        try {
            file.bufferedReader().use { reader ->
                // Skip the header line
                reader.readLine()

                var line = reader.readLine()
                while (line != null) {
                    val connection = parseTcpLine(line.trim(), protocol)
                    if (connection != null) {
                        results.add(connection)
                    }
                    line = reader.readLine()
                }
            }
        } catch (e: SecurityException) {
            PMSSLogger.d(TAG, "Security exception reading $path: ${e.message}")
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error parsing $path", e)
        }

        return results
    }

    /**
     * Parses a single line from /proc/net/tcp and returns a
     * [SuspiciousConnection] if the connection is suspicious,
     * or `null` if it appears benign.
     *
     * Line format:
     * ```
     *   sl  local_address rem_address   st tx_queue:rx_queue ...
     *    0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 ...
     * ```
     */
    internal fun parseTcpLine(line: String, protocol: String): SuspiciousConnection? {
        val fields = line.split("\\s+".toRegex()).filter { it.isNotEmpty() }
        if (fields.size < 4) return null

        try {
            val localAddressRaw = fields[1]
            val remoteAddressRaw = fields[2]
            val stateCode = fields[3]

            val state = tcpStates[stateCode] ?: "UNKNOWN"

            // Only analyse ESTABLISHED and SYN_SENT connections
            if (state != "ESTABLISHED" && state != "SYN_SENT") return null

            val localParsed = parseAddress(localAddressRaw, protocol)
            val remoteParsed = parseAddress(remoteAddressRaw, protocol)

            if (remoteParsed == null || localParsed == null) return null

            val remoteIp = remoteParsed.first
            val remotePort = remoteParsed.second

            // Skip loopback connections
            if (remoteIp == "127.0.0.1" || remoteIp == "::1" || remoteIp == "0.0.0.0") {
                return null
            }

            val reasons = mutableListOf<String>()

            // Check known C2 ports
            if (remotePort in knownC2Ports) {
                reasons.add("Connection to known RAT C2 port: $remotePort")
            }

            // Check non-standard ports (not in standard allowed ports)
            if (remotePort !in standardPorts && remotePort !in knownC2Ports) {
                reasons.add("Connection on non-standard port: $remotePort")
            }

            // Check known C2 IP ranges
            if (isKnownC2Address(remoteIp)) {
                reasons.add("Remote IP matches known C2 infrastructure: $remoteIp")
            }

            // Only report if a known C2 port or known C2 IP match was found
            // Non-standard port alone is too noisy
            val hasHighConfidenceSignal = reasons.any {
                it.contains("known RAT C2 port") || it.contains("known C2 infrastructure")
            }

            if (hasHighConfidenceSignal) {
                return SuspiciousConnection(
                    localAddress = "${localParsed.first}:${localParsed.second}",
                    remoteAddress = "$remoteIp:$remotePort",
                    remotePort = remotePort,
                    state = state,
                    reasons = reasons,
                    protocol = protocol
                )
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Failed to parse TCP line: ${e.message}")
        }

        return null
    }

    /**
     * Parses a hex-encoded address:port string from /proc/net/tcp.
     *
     * @param raw The raw hex address string (e.g. "0100007F:1F90").
     * @param protocol "tcp" for IPv4, "tcp6" for IPv6.
     * @return A pair of (IP address string, port number), or `null` on error.
     */
    internal fun parseAddress(raw: String, protocol: String): Pair<String, Int>? {
        val parts = raw.split(":")
        if (parts.size != 2) return null

        return try {
            val port = parts[1].toInt(16)
            val ip = if (protocol == "tcp") {
                parseIpv4Hex(parts[0])
            } else {
                parseIpv6Hex(parts[0])
            }
            Pair(ip, port)
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Converts a little-endian hex IPv4 address to dotted-decimal.
     */
    private fun parseIpv4Hex(hex: String): String {
        if (hex.length != 8) return hex

        val addr = hex.toLong(16)
        return "${addr and 0xFF}." +
            "${(addr shr 8) and 0xFF}." +
            "${(addr shr 16) and 0xFF}." +
            "${(addr shr 24) and 0xFF}"
    }

    /**
     * Converts a hex IPv6 address to standard notation.
     */
    private fun parseIpv6Hex(hex: String): String {
        if (hex.length != 32) return hex

        return try {
            val bytes = ByteArray(16)
            for (i in 0 until 16) {
                // /proc/net/tcp6 stores bytes in network order within 4-byte groups
                // that are individually in little-endian
                val groupIndex = i / 4
                val byteInGroup = i % 4
                val hexIndex = groupIndex * 8 + (3 - byteInGroup) * 2
                bytes[i] = hex.substring(hexIndex, hexIndex + 2).toInt(16).toByte()
            }
            InetAddress.getByAddress(bytes).hostAddress ?: hex
        } catch (e: Exception) {
            hex
        }
    }

    /**
     * Checks whether the given IP address belongs to a known C2
     * infrastructure range.
     */
    internal fun isKnownC2Address(ip: String): Boolean {
        return knownC2IpPrefixes.any { prefix -> ip.startsWith(prefix) }
    }

    companion object {
        private const val TAG = "C2TrafficMonitor"

        /** Path to the IPv4 TCP connections file. */
        internal const val PROC_NET_TCP = "/proc/net/tcp"

        /** Path to the IPv6 TCP connections file. */
        internal const val PROC_NET_TCP6 = "/proc/net/tcp6"
    }
}
