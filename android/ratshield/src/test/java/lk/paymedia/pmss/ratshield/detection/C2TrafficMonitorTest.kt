/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.detection

import com.google.common.truth.Truth.assertThat
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [C2TrafficMonitor].
 *
 * Tests cover TCP line parsing, address decoding, C2 port detection,
 * and known C2 IP range matching. Network-level integration testing
 * is not possible in JVM unit tests, so these tests focus on the
 * parsing and classification logic.
 */
class C2TrafficMonitorTest {

    private lateinit var monitor: C2TrafficMonitor

    @Before
    fun setUp() {
        monitor = C2TrafficMonitor()
    }

    // ── Address Parsing ──────────────────────────────────────────────

    @Test
    fun `parseAddress decodes IPv4 loopback correctly`() {
        // 0100007F = 127.0.0.1 in little-endian, port 0x1F90 = 8080
        val result = monitor.parseAddress("0100007F:1F90", "tcp")
        assertThat(result).isNotNull()
        assertThat(result!!.first).isEqualTo("127.0.0.1")
        assertThat(result.second).isEqualTo(8080)
    }

    @Test
    fun `parseAddress decodes IPv4 address correctly`() {
        // C0A80001 = 192.168.0.1 -> but in little-endian from proc:
        // 0100A8C0 = 192.168.0.1 (bytes reversed per 4-byte word)
        val result = monitor.parseAddress("0100A8C0:01BB", "tcp")
        assertThat(result).isNotNull()
        assertThat(result!!.first).isEqualTo("192.168.0.1")
        assertThat(result.second).isEqualTo(443)
    }

    @Test
    fun `parseAddress decodes port 4444 correctly`() {
        // Port 4444 = 0x115C
        val result = monitor.parseAddress("00000000:115C", "tcp")
        assertThat(result).isNotNull()
        assertThat(result!!.second).isEqualTo(4444)
    }

    @Test
    fun `parseAddress returns null for invalid format`() {
        val result = monitor.parseAddress("invalid", "tcp")
        assertThat(result).isNull()
    }

    @Test
    fun `parseAddress returns null for empty string`() {
        val result = monitor.parseAddress("", "tcp")
        assertThat(result).isNull()
    }

    // ── TCP Line Parsing ─────────────────────────────────────────────

    @Test
    fun `parseTcpLine flags connection on known C2 port 4444`() {
        // Simulates an ESTABLISHED connection to port 4444
        // State 01 = ESTABLISHED
        val line = "   0: 0100007F:C350 B9D71339:115C 01 00000000:00000000 " +
            "00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0"
        val result = monitor.parseTcpLine(line, "tcp")
        assertThat(result).isNotNull()
        assertThat(result!!.remotePort).isEqualTo(4444)
        assertThat(result.reasons).isNotEmpty()
    }

    @Test
    fun `parseTcpLine flags connection on known C2 port 31337`() {
        // Port 31337 = 0x7A69
        val line = "   1: 0100007F:C350 0A0A0A0A:7A69 01 00000000:00000000 " +
            "00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0"
        val result = monitor.parseTcpLine(line, "tcp")
        assertThat(result).isNotNull()
        assertThat(result!!.remotePort).isEqualTo(31337)
    }

    @Test
    fun `parseTcpLine ignores loopback connections`() {
        // Remote address 127.0.0.1 (0100007F) - should be skipped
        val line = "   0: 0100007F:C350 0100007F:115C 01 00000000:00000000 " +
            "00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0"
        val result = monitor.parseTcpLine(line, "tcp")
        assertThat(result).isNull()
    }

    @Test
    fun `parseTcpLine ignores LISTEN state`() {
        // State 0A = LISTEN
        val line = "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 " +
            "00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0"
        val result = monitor.parseTcpLine(line, "tcp")
        assertThat(result).isNull()
    }

    @Test
    fun `parseTcpLine ignores standard port 443`() {
        // Port 443 = 0x01BB, state ESTABLISHED (01)
        // Remote: 8.8.8.8 = 08080808 little-endian
        val line = "   0: 0100007F:C350 08080808:01BB 01 00000000:00000000 " +
            "00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0"
        val result = monitor.parseTcpLine(line, "tcp")
        // Standard port on non-C2 IP should not be flagged
        assertThat(result).isNull()
    }

    @Test
    fun `parseTcpLine returns null for malformed line`() {
        val result = monitor.parseTcpLine("not a valid line", "tcp")
        assertThat(result).isNull()
    }

    @Test
    fun `parseTcpLine returns null for empty line`() {
        val result = monitor.parseTcpLine("", "tcp")
        assertThat(result).isNull()
    }

    @Test
    fun `parseTcpLine ignores TIME_WAIT connections`() {
        // State 06 = TIME_WAIT
        val line = "   0: 0100007F:C350 0A0A0A0A:115C 06 00000000:00000000 " +
            "00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0"
        val result = monitor.parseTcpLine(line, "tcp")
        assertThat(result).isNull()
    }

    // ── Known C2 IP Matching ─────────────────────────────────────────

    @Test
    fun `isKnownC2Address matches known C2 IP prefix`() {
        val result = monitor.isKnownC2Address("185.215.113.42")
        assertThat(result).isTrue()
    }

    @Test
    fun `isKnownC2Address matches another known prefix`() {
        val result = monitor.isKnownC2Address("91.92.240.100")
        assertThat(result).isTrue()
    }

    @Test
    fun `isKnownC2Address returns false for Google DNS`() {
        val result = monitor.isKnownC2Address("8.8.8.8")
        assertThat(result).isFalse()
    }

    @Test
    fun `isKnownC2Address returns false for private IP`() {
        val result = monitor.isKnownC2Address("192.168.1.1")
        assertThat(result).isFalse()
    }

    @Test
    fun `isKnownC2Address returns false for localhost`() {
        val result = monitor.isKnownC2Address("127.0.0.1")
        assertThat(result).isFalse()
    }

    // ── C2DetectionResult ────────────────────────────────────────────

    @Test
    fun `CLEAN result has detected false`() {
        val clean = C2DetectionResult.CLEAN
        assertThat(clean.detected).isFalse()
        assertThat(clean.suspiciousConnections).isEmpty()
    }

    @Test
    fun `detection result contains suspicious connection details`() {
        val result = C2DetectionResult(
            detected = true,
            suspiciousConnections = listOf(
                SuspiciousConnection(
                    localAddress = "192.168.1.10:49152",
                    remoteAddress = "185.215.113.42:4444",
                    remotePort = 4444,
                    state = "ESTABLISHED",
                    reasons = listOf("Connection to known RAT C2 port: 4444"),
                    protocol = "tcp"
                )
            )
        )
        assertThat(result.detected).isTrue()
        assertThat(result.suspiciousConnections).hasSize(1)
        assertThat(result.suspiciousConnections[0].remotePort).isEqualTo(4444)
    }

    // ── parseProcNet ─────────────────────────────────────────────────

    @Test
    fun `parseProcNet returns empty list for non-existent file`() {
        val result = monitor.parseProcNet("/nonexistent/path", "tcp")
        assertThat(result).isEmpty()
    }
}
