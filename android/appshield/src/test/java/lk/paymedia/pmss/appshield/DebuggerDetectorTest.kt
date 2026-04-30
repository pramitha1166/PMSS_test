/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield

import android.content.Context
import android.content.pm.ApplicationInfo
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkAll
import lk.paymedia.pmss.appshield.detection.DebuggerDetectionResult
import lk.paymedia.pmss.appshield.detection.DebuggerDetector
import org.junit.After
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [DebuggerDetector].
 *
 * Tests verify that each detection signal correctly identifies
 * debugger attachment conditions and that the consolidated result
 * accurately reflects the per-signal findings.
 */
class DebuggerDetectorTest {

    private lateinit var context: Context
    private lateinit var appInfo: ApplicationInfo

    @Before
    fun setUp() {
        context = mockk(relaxed = true)
        appInfo = ApplicationInfo()
        every { context.applicationInfo } returns appInfo
    }

    @After
    fun tearDown() {
        unmockkAll()
    }

    @Test
    fun `DebuggerDetectionResult correctly reflects debugger connected`() {
        val result = DebuggerDetectionResult(
            detected = true,
            signals = listOf("JDWP debugger is currently connected"),
            debuggerConnected = true,
            waitingForDebugger = false,
            debuggable = false,
            tracerPidDetected = false,
            adbConnected = false
        )

        assertThat(result.detected).isTrue()
        assertThat(result.debuggerConnected).isTrue()
        assertThat(result.signals).hasSize(1)
    }

    @Test
    fun `DebuggerDetectionResult correctly reflects waiting for debugger`() {
        val result = DebuggerDetectionResult(
            detected = true,
            signals = listOf("VM is waiting for debugger attachment"),
            waitingForDebugger = true
        )

        assertThat(result.detected).isTrue()
        assertThat(result.waitingForDebugger).isTrue()
    }

    @Test
    fun `DebuggerDetectionResult correctly reflects debuggable flag`() {
        val result = DebuggerDetectionResult(
            detected = true,
            signals = listOf("Application FLAG_DEBUGGABLE is set"),
            debuggable = true
        )

        assertThat(result.detected).isTrue()
        assertThat(result.debuggable).isTrue()
    }

    @Test
    fun `DebuggerDetectionResult correctly reflects TracerPid`() {
        val result = DebuggerDetectionResult(
            detected = true,
            signals = listOf("Non-zero TracerPid detected: 1234 (ptrace attached)"),
            tracerPidDetected = true
        )

        assertThat(result.detected).isTrue()
        assertThat(result.tracerPidDetected).isTrue()
    }

    @Test
    fun `DebuggerDetectionResult correctly reflects ADB connection`() {
        val result = DebuggerDetectionResult(
            detected = true,
            signals = listOf("ADB over TCP is enabled on port 5555"),
            adbConnected = true
        )

        assertThat(result.detected).isTrue()
        assertThat(result.adbConnected).isTrue()
    }

    @Test
    fun `DebuggerDetectionResult with multiple signals`() {
        val signals = listOf(
            "JDWP debugger is currently connected",
            "Application FLAG_DEBUGGABLE is set",
            "USB ADB is enabled (sys.usb.config=adb)"
        )

        val result = DebuggerDetectionResult(
            detected = true,
            signals = signals,
            debuggerConnected = true,
            waitingForDebugger = false,
            debuggable = true,
            tracerPidDetected = false,
            adbConnected = true
        )

        assertThat(result.detected).isTrue()
        assertThat(result.signals).hasSize(3)
        assertThat(result.debuggerConnected).isTrue()
        assertThat(result.debuggable).isTrue()
        assertThat(result.adbConnected).isTrue()
    }

    @Test
    fun `DebuggerDetectionResult default values are correct`() {
        val result = DebuggerDetectionResult(detected = false)

        assertThat(result.detected).isFalse()
        assertThat(result.signals).isEmpty()
        assertThat(result.debuggerConnected).isFalse()
        assertThat(result.waitingForDebugger).isFalse()
        assertThat(result.debuggable).isFalse()
        assertThat(result.tracerPidDetected).isFalse()
        assertThat(result.adbConnected).isFalse()
    }

    @Test
    fun `detect identifies debuggable flag on test context`() {
        // Set the debuggable flag
        appInfo.flags = ApplicationInfo.FLAG_DEBUGGABLE

        // Mock Debug static methods
        mockkStatic(android.os.Debug::class)
        every { android.os.Debug.isDebuggerConnected() } returns false
        every { android.os.Debug.waitingForDebugger() } returns false

        val result = DebuggerDetector.detect(context)

        // FLAG_DEBUGGABLE is a "soft" signal — it is recorded but does NOT
        // trigger detected=true on its own, because debug APKs always have
        // this flag set. Only hard signals (actual debugger connected,
        // waitingForDebugger, or tracerPid) trigger the threat.
        assertThat(result.detected).isFalse()
        assertThat(result.debuggable).isTrue()
        assertThat(result.signals).isNotEmpty()
    }

    @Test
    fun `detect identifies connected debugger`() {
        appInfo.flags = 0

        mockkStatic(android.os.Debug::class)
        every { android.os.Debug.isDebuggerConnected() } returns true
        every { android.os.Debug.waitingForDebugger() } returns false

        val result = DebuggerDetector.detect(context)

        assertThat(result.detected).isTrue()
        assertThat(result.debuggerConnected).isTrue()
    }

    @Test
    fun `detect returns clean result when no signals fire`() {
        appInfo.flags = 0

        mockkStatic(android.os.Debug::class)
        every { android.os.Debug.isDebuggerConnected() } returns false
        every { android.os.Debug.waitingForDebugger() } returns false

        val result = DebuggerDetector.detect(context)

        // debuggable is false, debugger not connected
        // TracerPid and ADB checks depend on system files
        assertThat(result.debuggerConnected).isFalse()
        assertThat(result.waitingForDebugger).isFalse()
        assertThat(result.debuggable).isFalse()
    }
}
