/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield.detection

import android.app.ActivityManager
import android.content.Context
import android.hardware.display.DisplayManager
import android.os.Build
import android.view.Display
import lk.paymedia.pmss.core.util.PMSSLogger
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Detects active screen recording, screen casting, and screen
 * capture sessions.
 *
 * Screen recording detection is important for banking applications
 * because malware can record sensitive information such as account
 * numbers, balances, and transaction details displayed on screen.
 *
 * ## Detection Methods
 *
 * 1. **Virtual display detection**: Monitors [DisplayManager] for
 *    virtual displays that indicate screen mirroring or capture.
 * 2. **Process scanning**: Checks for known screen recording app
 *    processes in the running process list.
 * 3. **ADB screenrecord detection**: Scans /proc for the ADB
 *    screenrecord command (development/debug scenarios).
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe. The display listener callback
 * executes on the handler thread provided during registration.
 */
internal class ScreenRecordingDetector(
    private val context: Context
) {

    private val displayManager: DisplayManager? =
        context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager

    private val activityManager: ActivityManager? =
        context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager

    private val recordingDetected = AtomicBoolean(false)

    /**
     * Registered display listener for real-time virtual display monitoring.
     */
    private var displayListener: DisplayManager.DisplayListener? = null

    /**
     * Callback invoked when screen recording is detected or stops.
     */
    private var onRecordingStateChanged: ((Boolean) -> Unit)? = null

    /**
     * Performs a full screen recording detection scan.
     *
     * Checks all detection methods and returns a comprehensive result.
     *
     * @return A [ScreenRecordingDetectionResult] with details about
     *     detected recording activity.
     */
    fun detect(): ScreenRecordingDetectionResult {
        val virtualDisplays = detectVirtualDisplays()
        val recordingApps = detectRecordingApps()
        val adbRecording = detectAdbScreenRecord()

        val isRecording = virtualDisplays.isNotEmpty() || recordingApps.isNotEmpty() || adbRecording
        recordingDetected.set(isRecording)

        return ScreenRecordingDetectionResult(
            isRecording = isRecording,
            virtualDisplaysDetected = virtualDisplays,
            recordingAppsDetected = recordingApps,
            adbScreenRecordActive = adbRecording
        )
    }

    /**
     * Quick check: returns `true` if any screen recording indicator
     * is currently active.
     *
     * This is a lightweight check suitable for periodic polling.
     *
     * @return `true` if screen recording is detected.
     */
    fun isRecordingActive(): Boolean {
        return detectVirtualDisplays().isNotEmpty() ||
            detectRecordingApps().isNotEmpty() ||
            detectAdbScreenRecord()
    }

    /**
     * Registers a [DisplayManager.DisplayListener] to detect virtual
     * display changes in real-time.
     *
     * The listener monitors for new virtual displays being added,
     * which typically indicates a screen capture or mirroring session
     * has started.
     *
     * @param onStateChanged Callback invoked when recording state
     *     changes. `true` = recording detected, `false` = recording stopped.
     */
    fun startMonitoring(onStateChanged: (Boolean) -> Unit) {
        this.onRecordingStateChanged = onStateChanged

        if (displayListener != null) {
            PMSSLogger.d(TAG, "Display listener already registered")
            return
        }

        val listener = object : DisplayManager.DisplayListener {
            override fun onDisplayAdded(displayId: Int) {
                PMSSLogger.d(TAG, "Display added: $displayId")
                checkForVirtualDisplay(displayId)
            }

            override fun onDisplayRemoved(displayId: Int) {
                PMSSLogger.d(TAG, "Display removed: $displayId")
                // Re-check if recording has stopped
                val stillRecording = detectVirtualDisplays().isNotEmpty()
                if (!stillRecording && recordingDetected.compareAndSet(true, false)) {
                    try {
                        onRecordingStateChanged?.invoke(false)
                    } catch (e: Exception) {
                        PMSSLogger.e(TAG, "Error in recording state callback", e)
                    }
                }
            }

            override fun onDisplayChanged(displayId: Int) {
                // Display property changed; re-check
                checkForVirtualDisplay(displayId)
            }
        }

        displayListener = listener

        try {
            displayManager?.registerDisplayListener(listener, null)
            PMSSLogger.i(TAG, "Display listener registered for screen recording detection")
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to register display listener", e)
        }
    }

    /**
     * Stops real-time display monitoring by unregistering the
     * display listener.
     */
    fun stopMonitoring() {
        displayListener?.let { listener ->
            try {
                displayManager?.unregisterDisplayListener(listener)
                PMSSLogger.i(TAG, "Display listener unregistered")
            } catch (e: Exception) {
                PMSSLogger.e(TAG, "Failed to unregister display listener", e)
            }
        }
        displayListener = null
        onRecordingStateChanged = null
    }

    /**
     * Checks if a specific display is a virtual display (screen capture).
     *
     * @param displayId The display identifier to check.
     */
    private fun checkForVirtualDisplay(displayId: Int) {
        try {
            val display = displayManager?.getDisplay(displayId) ?: return

            if (isVirtualDisplay(display)) {
                PMSSLogger.w(TAG, "Virtual display detected: ${display.name} (id=$displayId)")
                if (recordingDetected.compareAndSet(false, true)) {
                    try {
                        onRecordingStateChanged?.invoke(true)
                    } catch (e: Exception) {
                        PMSSLogger.e(TAG, "Error in recording state callback", e)
                    }
                }
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error checking display $displayId", e)
        }
    }

    /**
     * Detects virtual displays that indicate screen capture or mirroring.
     *
     * Virtual displays are created by MediaProjection for screen recording,
     * by Chromecast for mirroring, and by similar screen capture mechanisms.
     *
     * @return List of virtual display names detected.
     */
    internal fun detectVirtualDisplays(): List<String> {
        val virtualDisplays = mutableListOf<String>()

        try {
            val displays = displayManager?.displays ?: return emptyList()

            for (display in displays) {
                if (isVirtualDisplay(display)) {
                    virtualDisplays.add(display.name ?: "unknown_virtual_display")
                }
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error detecting virtual displays", e)
        }

        return virtualDisplays
    }

    /**
     * Determines whether a display is a virtual display (screen capture).
     *
     * @param display The display to check.
     * @return `true` if the display is virtual.
     */
    internal fun isVirtualDisplay(display: Display): Boolean {
        // Virtual displays have flags indicating they are not a real display
        val flags = display.flags

        // FLAG_PRESENTATION = 1 << 1 = 2, FLAG_PRIVATE = 1 << 2 = 4
        val isPresentation = (flags and Display.FLAG_PRESENTATION) != 0
        val isPrivate = (flags and Display.FLAG_PRIVATE) != 0

        // Check display name patterns for common virtual display names
        val displayName = display.name?.lowercase() ?: ""
        val isVirtualByName = VIRTUAL_DISPLAY_NAME_PATTERNS.any { pattern ->
            displayName.contains(pattern)
        }

        // A display that is both a presentation display and private
        // or matches virtual display name patterns is likely a capture
        return (isPresentation && isPrivate) || isVirtualByName
    }

    /**
     * Scans running processes for known screen recording applications.
     *
     * @return List of package names of detected recording apps.
     */
    internal fun detectRecordingApps(): List<String> {
        val detectedApps = mutableListOf<String>()

        try {
            val runningProcesses = activityManager?.runningAppProcesses ?: return emptyList()

            for (processInfo in runningProcesses) {
                val processName = processInfo.processName?.lowercase() ?: continue
                val packageName = processName.split(":").firstOrNull() ?: processName

                if (KNOWN_RECORDING_APPS.any { packageName.contains(it) }) {
                    detectedApps.add(packageName)
                    PMSSLogger.d(TAG, "Screen recording app detected: $packageName")
                }
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error scanning for recording apps", e)
        }

        return detectedApps
    }

    /**
     * Checks for the ADB `screenrecord` command running on the device.
     *
     * This scans the /proc filesystem for processes running the
     * screenrecord binary, which is available via ADB for development.
     *
     * @return `true` if ADB screenrecord appears to be active.
     */
    internal fun detectAdbScreenRecord(): Boolean {
        return try {
            val procDir = File("/proc")
            if (!procDir.exists() || !procDir.isDirectory) {
                return false
            }

            val pidDirs = procDir.listFiles { file ->
                file.isDirectory && file.name.matches(Regex("\\d+"))
            } ?: return false

            for (pidDir in pidDirs) {
                val cmdlineFile = File(pidDir, "cmdline")
                if (cmdlineFile.exists() && cmdlineFile.canRead()) {
                    try {
                        val cmdline = cmdlineFile.readText()
                            .replace('\u0000', ' ')
                            .trim()

                        if (cmdline.contains("screenrecord")) {
                            PMSSLogger.w(TAG, "ADB screenrecord process detected")
                            return true
                        }
                    } catch (e: Exception) {
                        // Skip files we cannot read (permission denied)
                    }
                }
            }

            false
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error scanning for ADB screenrecord", e)
            false
        }
    }

    /**
     * Returns `true` if screen recording was detected in the most
     * recent scan.
     */
    fun wasRecordingDetected(): Boolean = recordingDetected.get()

    /**
     * Result of a screen recording detection scan.
     *
     * @property isRecording `true` if any form of screen recording is detected.
     * @property virtualDisplaysDetected Names of virtual displays found.
     * @property recordingAppsDetected Package names of detected recording apps.
     * @property adbScreenRecordActive `true` if ADB screenrecord is running.
     */
    data class ScreenRecordingDetectionResult(
        val isRecording: Boolean,
        val virtualDisplaysDetected: List<String>,
        val recordingAppsDetected: List<String>,
        val adbScreenRecordActive: Boolean
    )

    companion object {
        private const val TAG = "ScreenRecordDetector"

        /**
         * Name patterns for virtual displays created by screen capture/recording.
         *
         * Note: "cast" was removed because it matches legitimate Chromecast
         * display names (e.g. "Living Room TV cast"). Instead we use the
         * more specific "screencast" pattern.
         */
        private val VIRTUAL_DISPLAY_NAME_PATTERNS = listOf(
            "mediaprojection",
            "screen_capture",
            "screencapture",
            "virtualscreen",
            "virtual display",
            "screenrecord",
            "screencast"
        )

        /**
         * Package name fragments of known screen recording applications.
         *
         * Note: "com.android.shell" was removed because it runs on
         * every Android device as part of the system. ADB screenrecord
         * is detected separately via [detectAdbScreenRecord].
         */
        private val KNOWN_RECORDING_APPS = listOf(
            "screenrecorder",
            "screen.recorder",
            "screenrecord",
            "screen_record",
            "az.screen.recorder",
            "com.kimcy929.screenrecorder",
            "com.nll.screenrecorder",
            "com.duapps.recorder",
            "com.mobizen",
            "com.hecorat.screenrecorder",
            "com.rec.screen.recorder"
        )
    }
}
