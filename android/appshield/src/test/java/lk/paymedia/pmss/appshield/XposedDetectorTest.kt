/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.unmockkAll
import lk.paymedia.pmss.appshield.detection.XposedDetectionResult
import lk.paymedia.pmss.appshield.detection.XposedDetector
import org.junit.After
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [XposedDetector].
 *
 * Tests verify that each detection signal correctly identifies
 * Xposed/LSPosed artifacts and that the consolidated result
 * accurately reflects the per-signal findings.
 */
class XposedDetectorTest {

    private lateinit var context: Context
    private lateinit var packageManager: PackageManager

    @Before
    fun setUp() {
        context = mockk(relaxed = true)
        packageManager = mockk(relaxed = true)
        every { context.packageManager } returns packageManager
    }

    @After
    fun tearDown() {
        unmockkAll()
    }

    @Test
    fun `detect returns not detected on clean environment`() {
        // Mock package manager to throw NameNotFoundException for all Xposed packages
        every {
            packageManager.getPackageInfo(any<String>(), any<Int>())
        } throws PackageManager.NameNotFoundException()

        val result = XposedDetector.detect(context)

        // In a clean JVM environment, Xposed classes are not loadable
        // and filesystem artifacts do not exist
        assertThat(result.detected).isFalse()
        assertThat(result.xposedBridgeLoaded).isFalse()
        assertThat(result.xposedHelpersLoaded).isFalse()
    }

    @Test
    fun `detect reports LSPosed when manager package is installed`() {
        // Mock LSPosed manager as installed
        every {
            packageManager.getPackageInfo("org.lsposed.manager", any<Int>())
        } returns PackageInfo()

        // Other packages not found
        every {
            packageManager.getPackageInfo(
                match<String> { it != "org.lsposed.manager" },
                any<Int>()
            )
        } throws PackageManager.NameNotFoundException()

        val result = XposedDetector.detect(context)

        assertThat(result.detected).isTrue()
        assertThat(result.lsposedDetected).isTrue()
        assertThat(result.signals).isNotEmpty()
    }

    @Test
    fun `XposedDetectionResult correctly reports bridge loaded`() {
        val result = XposedDetectionResult(
            detected = true,
            signals = listOf("Xposed class loadable: de.robv.android.xposed.XposedBridge"),
            xposedBridgeLoaded = true,
            xposedHelpersLoaded = false,
            lsposedDetected = false,
            xposedFilePresent = false,
            xposedInStackTrace = false
        )

        assertThat(result.detected).isTrue()
        assertThat(result.xposedBridgeLoaded).isTrue()
        assertThat(result.signals).hasSize(1)
    }

    @Test
    fun `XposedDetectionResult correctly reports helpers loaded`() {
        val result = XposedDetectionResult(
            detected = true,
            signals = listOf("Xposed class loadable: de.robv.android.xposed.XposedHelpers"),
            xposedBridgeLoaded = false,
            xposedHelpersLoaded = true
        )

        assertThat(result.detected).isTrue()
        assertThat(result.xposedHelpersLoaded).isTrue()
    }

    @Test
    fun `XposedDetectionResult with multiple signals`() {
        val signals = listOf(
            "Xposed class loadable: de.robv.android.xposed.XposedBridge",
            "Xposed filesystem artifact found: /system/framework/XposedBridge.jar",
            "Xposed manager package installed: org.lsposed.manager"
        )

        val result = XposedDetectionResult(
            detected = true,
            signals = signals,
            xposedBridgeLoaded = true,
            xposedHelpersLoaded = false,
            lsposedDetected = true,
            xposedFilePresent = true,
            xposedInStackTrace = false
        )

        assertThat(result.detected).isTrue()
        assertThat(result.signals).hasSize(3)
        assertThat(result.xposedBridgeLoaded).isTrue()
        assertThat(result.lsposedDetected).isTrue()
        assertThat(result.xposedFilePresent).isTrue()
    }

    @Test
    fun `XposedDetectionResult default values are correct`() {
        val result = XposedDetectionResult(detected = false)

        assertThat(result.detected).isFalse()
        assertThat(result.signals).isEmpty()
        assertThat(result.xposedBridgeLoaded).isFalse()
        assertThat(result.xposedHelpersLoaded).isFalse()
        assertThat(result.lsposedDetected).isFalse()
        assertThat(result.xposedFilePresent).isFalse()
        assertThat(result.xposedInStackTrace).isFalse()
    }

    @Test
    fun `detect handles package manager exceptions gracefully`() {
        every {
            packageManager.getPackageInfo(any<String>(), any<Int>())
        } throws RuntimeException("PackageManager died")

        // Should not throw, should return a result
        val result = XposedDetector.detect(context)
        assertThat(result).isNotNull()
    }

    @Test
    fun `XposedDetectionResult with stack trace detection`() {
        val result = XposedDetectionResult(
            detected = true,
            signals = listOf("Xposed class in stack trace: de.robv.android.xposed.XposedBridge.handleHookedMethod"),
            xposedInStackTrace = true
        )

        assertThat(result.detected).isTrue()
        assertThat(result.xposedInStackTrace).isTrue()
    }
}
