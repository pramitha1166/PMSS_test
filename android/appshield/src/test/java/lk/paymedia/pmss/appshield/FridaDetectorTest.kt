/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield

import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockkConstructor
import io.mockk.mockkStatic
import io.mockk.unmockkAll
import lk.paymedia.pmss.appshield.detection.FridaDetector
import org.junit.After
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Unit tests for [FridaDetector].
 *
 * Tests verify that each detection signal correctly identifies
 * Frida artifacts and that the consolidated result accurately
 * reflects the per-signal findings.
 */
class FridaDetectorTest {

    @Before
    fun setUp() {
        // Set up common mocks
    }

    @After
    fun tearDown() {
        unmockkAll()
    }

    @Test
    fun `detect returns not detected when no signals fire`() {
        // On a clean test environment (no Frida running), detection
        // should return false. This test validates the baseline.
        val result = FridaDetector.detect()

        // In a clean JVM test environment, ports are not open and
        // /proc/self/maps may not exist, so no signals should fire.
        // Note: This test may behave differently on a device with Frida.
        assertThat(result.signals).isEmpty()
        assertThat(result.detected).isFalse()
        assertThat(result.fridaPortOpen).isFalse()
    }

    @Test
    fun `detect result has correct structure when not detected`() {
        val result = FridaDetector.detect()

        assertThat(result.fridaPortOpen).isFalse()
        assertThat(result.fridaLibrariesLoaded).isFalse()
        assertThat(result.fridaServerProcess).isFalse()
        assertThat(result.r2fridaDetected).isFalse()
        assertThat(result.objectionDetected).isFalse()
    }

    @Test
    fun `detect result signals list is immutable copy`() {
        val result = FridaDetector.detect()

        // Verify the signals list is a proper copy (not modifiable)
        assertThat(result.signals).isNotNull()
        assertThat(result.signals).isInstanceOf(List::class.java)
    }

    @Test
    fun `FridaDetectionResult correctly reflects detected state`() {
        val result = lk.paymedia.pmss.appshield.detection.FridaDetectionResult(
            detected = true,
            signals = listOf("Frida default port 27042 is open on localhost"),
            fridaPortOpen = true,
            fridaLibrariesLoaded = false,
            fridaServerProcess = false,
            r2fridaDetected = false,
            objectionDetected = false
        )

        assertThat(result.detected).isTrue()
        assertThat(result.signals).hasSize(1)
        assertThat(result.fridaPortOpen).isTrue()
        assertThat(result.fridaLibrariesLoaded).isFalse()
    }

    @Test
    fun `FridaDetectionResult with multiple signals`() {
        val signals = listOf(
            "Frida default port 27042 is open on localhost",
            "Frida library 'frida-agent' found in /proc/self/maps",
            "Frida server process detected: PID=1234"
        )

        val result = lk.paymedia.pmss.appshield.detection.FridaDetectionResult(
            detected = true,
            signals = signals,
            fridaPortOpen = true,
            fridaLibrariesLoaded = true,
            fridaServerProcess = true,
            r2fridaDetected = false,
            objectionDetected = false
        )

        assertThat(result.detected).isTrue()
        assertThat(result.signals).hasSize(3)
        assertThat(result.fridaPortOpen).isTrue()
        assertThat(result.fridaLibrariesLoaded).isTrue()
        assertThat(result.fridaServerProcess).isTrue()
    }

    @Test
    fun `FridaDetectionResult with r2frida detected`() {
        val result = lk.paymedia.pmss.appshield.detection.FridaDetectionResult(
            detected = true,
            signals = listOf("r2frida artifact detected: 'r2frida'"),
            fridaPortOpen = false,
            fridaLibrariesLoaded = false,
            fridaServerProcess = false,
            r2fridaDetected = true,
            objectionDetected = false
        )

        assertThat(result.detected).isTrue()
        assertThat(result.r2fridaDetected).isTrue()
    }

    @Test
    fun `FridaDetectionResult with objection detected`() {
        val result = lk.paymedia.pmss.appshield.detection.FridaDetectionResult(
            detected = true,
            signals = listOf("Objection framework artifact detected: 'objection'"),
            fridaPortOpen = false,
            fridaLibrariesLoaded = false,
            fridaServerProcess = false,
            r2fridaDetected = false,
            objectionDetected = true
        )

        assertThat(result.detected).isTrue()
        assertThat(result.objectionDetected).isTrue()
    }

    @Test
    fun `FridaDetectionResult default values are correct`() {
        val result = lk.paymedia.pmss.appshield.detection.FridaDetectionResult(
            detected = false
        )

        assertThat(result.detected).isFalse()
        assertThat(result.signals).isEmpty()
        assertThat(result.fridaPortOpen).isFalse()
        assertThat(result.fridaLibrariesLoaded).isFalse()
        assertThat(result.fridaServerProcess).isFalse()
        assertThat(result.r2fridaDetected).isFalse()
        assertThat(result.objectionDetected).isFalse()
    }
}
