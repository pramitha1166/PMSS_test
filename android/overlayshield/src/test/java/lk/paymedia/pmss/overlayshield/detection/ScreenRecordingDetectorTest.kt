/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield.detection

import android.app.ActivityManager
import android.content.Context
import android.hardware.display.DisplayManager
import android.view.Display
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [ScreenRecordingDetector].
 *
 * Tests virtual display detection, recording app process scanning,
 * ADB screenrecord detection, and display listener management.
 */
class ScreenRecordingDetectorTest {

    private lateinit var context: Context
    private lateinit var displayManager: DisplayManager
    private lateinit var activityManager: ActivityManager
    private lateinit var detector: ScreenRecordingDetector

    @Before
    fun setUp() {
        displayManager = mockk(relaxed = true)
        activityManager = mockk(relaxed = true)
        context = mockk(relaxed = true) {
            every { getSystemService(Context.DISPLAY_SERVICE) } returns displayManager
            every { getSystemService(Context.ACTIVITY_SERVICE) } returns activityManager
        }
        detector = ScreenRecordingDetector(context)
    }

    private fun createDisplay(
        name: String,
        displayId: Int = 1,
        flags: Int = 0
    ): Display {
        return mockk<Display>(relaxed = true) {
            every { this@mockk.name } returns name
            every { this@mockk.displayId } returns displayId
            every { this@mockk.flags } returns flags
        }
    }

    @Test
    fun `isVirtualDisplay detects presentation and private display`() {
        val display = createDisplay(
            name = "ScreenCapture",
            flags = Display.FLAG_PRESENTATION or Display.FLAG_PRIVATE
        )

        val result = detector.isVirtualDisplay(display)

        assertThat(result).isTrue()
    }

    @Test
    fun `isVirtualDisplay detects mediaprojection display by name`() {
        val display = createDisplay(
            name = "MediaProjection Virtual Display",
            flags = 0
        )

        val result = detector.isVirtualDisplay(display)

        assertThat(result).isTrue()
    }

    @Test
    fun `isVirtualDisplay detects screen capture display by name`() {
        val display = createDisplay(
            name = "screen_capture",
            flags = 0
        )

        val result = detector.isVirtualDisplay(display)

        assertThat(result).isTrue()
    }

    @Test
    fun `isVirtualDisplay does not flag Chromecast as virtual display`() {
        val display = createDisplay(
            name = "Chromecast Device",
            flags = 0
        )

        val result = detector.isVirtualDisplay(display)

        // Chromecast is a legitimate display, not a screen recording indicator
        assertThat(result).isFalse()
    }

    @Test
    fun `isVirtualDisplay detects screencast display by name`() {
        val display = createDisplay(
            name = "screencast_display",
            flags = 0
        )

        val result = detector.isVirtualDisplay(display)

        assertThat(result).isTrue()
    }

    @Test
    fun `isVirtualDisplay returns false for physical display`() {
        val display = createDisplay(
            name = "Built-in Screen",
            displayId = 0,
            flags = 0
        )

        val result = detector.isVirtualDisplay(display)

        assertThat(result).isFalse()
    }

    @Test
    fun `detectVirtualDisplays returns empty when no virtual displays`() {
        val physicalDisplay = createDisplay(
            name = "Built-in Screen",
            displayId = 0,
            flags = 0
        )

        every { displayManager.displays } returns arrayOf(physicalDisplay)

        val result = detector.detectVirtualDisplays()

        assertThat(result).isEmpty()
    }

    @Test
    fun `detectVirtualDisplays identifies virtual displays`() {
        val physicalDisplay = createDisplay("Built-in Screen", 0, 0)
        val virtualDisplay = createDisplay(
            "MediaProjection",
            1,
            Display.FLAG_PRESENTATION or Display.FLAG_PRIVATE
        )

        every { displayManager.displays } returns arrayOf(physicalDisplay, virtualDisplay)

        val result = detector.detectVirtualDisplays()

        assertThat(result).hasSize(1)
        assertThat(result[0]).isEqualTo("MediaProjection")
    }

    @Test
    fun `detectVirtualDisplays handles null display manager`() {
        val contextNoDM = mockk<Context>(relaxed = true) {
            every { getSystemService(Context.DISPLAY_SERVICE) } returns null
            every { getSystemService(Context.ACTIVITY_SERVICE) } returns activityManager
        }
        val detectorNoDM = ScreenRecordingDetector(contextNoDM)

        val result = detectorNoDM.detectVirtualDisplays()

        assertThat(result).isEmpty()
    }

    @Test
    fun `detectRecordingApps identifies known recording app`() {
        val processInfo = ActivityManager.RunningAppProcessInfo().apply {
            processName = "com.mobizen.screenrecorder"
        }

        every { activityManager.runningAppProcesses } returns listOf(processInfo)

        val result = detector.detectRecordingApps()

        assertThat(result).isNotEmpty()
    }

    @Test
    fun `detectRecordingApps returns empty when no recording apps running`() {
        val processInfo = ActivityManager.RunningAppProcessInfo().apply {
            processName = "com.example.normalapp"
        }

        every { activityManager.runningAppProcesses } returns listOf(processInfo)

        val result = detector.detectRecordingApps()

        assertThat(result).isEmpty()
    }

    @Test
    fun `detectRecordingApps handles null process list`() {
        every { activityManager.runningAppProcesses } returns null

        val result = detector.detectRecordingApps()

        assertThat(result).isEmpty()
    }

    @Test
    fun `detectRecordingApps handles empty process list`() {
        every { activityManager.runningAppProcesses } returns emptyList()

        val result = detector.detectRecordingApps()

        assertThat(result).isEmpty()
    }

    @Test
    fun `detect combines all detection methods`() {
        // No virtual displays
        val physicalDisplay = createDisplay("Built-in", 0, 0)
        every { displayManager.displays } returns arrayOf(physicalDisplay)

        // No recording apps
        every { activityManager.runningAppProcesses } returns emptyList()

        val result = detector.detect()

        assertThat(result.isRecording).isFalse()
        assertThat(result.virtualDisplaysDetected).isEmpty()
        assertThat(result.recordingAppsDetected).isEmpty()
    }

    @Test
    fun `detect reports recording when virtual display present`() {
        val virtualDisplay = createDisplay(
            "MediaProjection",
            1,
            Display.FLAG_PRESENTATION or Display.FLAG_PRIVATE
        )
        every { displayManager.displays } returns arrayOf(virtualDisplay)
        every { activityManager.runningAppProcesses } returns emptyList()

        val result = detector.detect()

        assertThat(result.isRecording).isTrue()
        assertThat(result.virtualDisplaysDetected).isNotEmpty()
    }

    @Test
    fun `wasRecordingDetected reflects last scan result`() {
        // No recording
        val physicalDisplay = createDisplay("Built-in", 0, 0)
        every { displayManager.displays } returns arrayOf(physicalDisplay)
        every { activityManager.runningAppProcesses } returns emptyList()

        detector.detect()
        assertThat(detector.wasRecordingDetected()).isFalse()

        // Now add a virtual display
        val virtualDisplay = createDisplay(
            "MediaProjection",
            1,
            Display.FLAG_PRESENTATION or Display.FLAG_PRIVATE
        )
        every { displayManager.displays } returns arrayOf(virtualDisplay)

        detector.detect()
        assertThat(detector.wasRecordingDetected()).isTrue()
    }

    @Test
    fun `startMonitoring registers display listener`() {
        detector.startMonitoring { }

        verify {
            displayManager.registerDisplayListener(any(), any())
        }
    }

    @Test
    fun `stopMonitoring unregisters display listener`() {
        detector.startMonitoring { }
        detector.stopMonitoring()

        verify {
            displayManager.unregisterDisplayListener(any())
        }
    }

    @Test
    fun `startMonitoring is idempotent`() {
        detector.startMonitoring { }
        detector.startMonitoring { }

        // Should only register once
        verify(exactly = 1) {
            displayManager.registerDisplayListener(any(), any())
        }
    }

    @Test
    fun `isRecordingActive returns false when no indicators present`() {
        val physicalDisplay = createDisplay("Built-in", 0, 0)
        every { displayManager.displays } returns arrayOf(physicalDisplay)
        every { activityManager.runningAppProcesses } returns emptyList()

        val result = detector.isRecordingActive()

        assertThat(result).isFalse()
    }

    @Test
    fun `detectRecordingApps does not flag shell process`() {
        val processInfo = ActivityManager.RunningAppProcessInfo().apply {
            processName = "com.android.shell"
        }

        every { activityManager.runningAppProcesses } returns listOf(processInfo)

        val result = detector.detectRecordingApps()

        // com.android.shell runs on every device and is not a reliable
        // indicator of screen recording
        assertThat(result).doesNotContain("com.android.shell")
    }
}
