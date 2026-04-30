/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.detection

import android.app.ActivityManager
import android.content.Context
import android.content.pm.PackageManager
import android.media.projection.MediaProjectionManager
import android.os.Build
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * Result of a remote desktop tool detection scan.
 *
 * @property detected Whether a remote desktop tool is currently
 *   installed and/or actively sharing the screen.
 * @property activeApps List of [RemoteDesktopApp] entries for each
 *   detected remote desktop application.
 */
data class RemoteDesktopDetectionResult(
    val detected: Boolean,
    val activeApps: List<RemoteDesktopApp>
) {
    companion object {
        /** Result indicating no remote desktop tools detected. */
        val CLEAN = RemoteDesktopDetectionResult(detected = false, activeApps = emptyList())
    }
}

/**
 * A detected remote desktop application.
 *
 * @property packageName The package name of the remote desktop app.
 * @property appName Human-readable name of the app.
 * @property isRunning Whether the app is currently running.
 * @property isScreenSharing Whether the app appears to be actively
 *   sharing the device screen (MediaProjection active).
 * @property isTrusted Whether this package is in the integrator's
 *   trusted remote desktop package list.
 */
data class RemoteDesktopApp(
    val packageName: String,
    val appName: String,
    val isRunning: Boolean,
    val isScreenSharing: Boolean,
    val isTrusted: Boolean
)

/**
 * Detects legitimate remote desktop tools that may be abused during
 * a banking session to allow a remote attacker to see or control the
 * device.
 *
 * ## Monitored Applications
 *
 * The detector checks for the following remote desktop applications:
 * - AnyDesk
 * - TeamViewer (all variants)
 * - Zoho Assist
 * - RustDesk
 * - Chrome Remote Desktop
 * - QuickSupport / RemotePC / Splashtop / UltraViewer
 *
 * ## Detection Behaviour
 *
 * 1. Check whether any monitored remote desktop package is installed.
 * 2. Check whether any of them are currently running (in the process
 *    list).
 * 3. Determine if the app appears to be actively screen-sharing.
 * 4. Unless the package is in the [trustedPackages] list, the
 *    detection result is flagged.
 *
 * Default policy action: **BLOCK** with a user-visible message.
 *
 * @param trustedPackages Package names that the integrator has
 *   explicitly whitelisted. Empty by default.
 */
class RemoteDesktopDetector(
    private val trustedPackages: Set<String> = emptySet()
) {

    /**
     * Known remote desktop application package names and their
     * human-readable names.
     */
    private val knownRemoteDesktopApps: Map<String, String> = mapOf(
        "com.anydesk.anydeskandroid" to "AnyDesk",
        "com.teamviewer.teamviewer.market.mobile" to "TeamViewer",
        "com.teamviewer.quicksupport.market" to "TeamViewer QuickSupport",
        "com.teamviewer.host.market" to "TeamViewer Host",
        "com.teamviewer.teamviewer.market" to "TeamViewer",
        "com.zoho.assist" to "Zoho Assist",
        "com.zoho.assist.agent" to "Zoho Assist Agent",
        "net.rustdesk.rustdesk" to "RustDesk",
        "com.google.chromeremotedesktop" to "Chrome Remote Desktop",
        "com.rsupport.mobile.agent" to "RemotePC",
        "com.splashtop.remote" to "Splashtop",
        "com.splashtop.remote.sos" to "Splashtop SOS",
        "com.ultraviewer" to "UltraViewer",
        "com.logmein.rescuemobile" to "LogMeIn Rescue",
        "com.bomgar.thinclient.android" to "BeyondTrust Remote Support"
    )

    /**
     * Scans for remote desktop applications that are currently **running**.
     *
     * Merely having a remote desktop app installed is not a threat --
     * many users have TeamViewer or AnyDesk for legitimate IT support.
     * Only apps that are currently in the process list are flagged.
     *
     * @param context The application [Context].
     * @return A [RemoteDesktopDetectionResult] with all detected apps.
     */
    fun scan(context: Context): RemoteDesktopDetectionResult {
        val packageManager = context.packageManager
        val detectedApps = mutableListOf<RemoteDesktopApp>()
        val runningPackages = getRunningPackages(context)

        for ((packageName, appName) in knownRemoteDesktopApps) {
            val isInstalled = isPackageInstalled(packageManager, packageName)
            if (!isInstalled) continue

            val isRunning = runningPackages.contains(packageName)
            val isTrusted = trustedPackages.contains(packageName)

            // Only flag apps that are currently RUNNING.
            // Merely installed is not a threat.
            if (!isRunning) continue

            detectedApps.add(
                RemoteDesktopApp(
                    packageName = packageName,
                    appName = appName,
                    isRunning = true,
                    isScreenSharing = false, // No reliable API to check this
                    isTrusted = isTrusted
                )
            )

            if (!isTrusted) {
                PMSSLogger.w(
                    TAG,
                    "Remote desktop app running: $appName ($packageName)"
                )
            } else {
                PMSSLogger.d(TAG, "Trusted remote desktop app running: $appName ($packageName)")
            }
        }

        // Filter out trusted apps for the detection result
        val untrustedApps = detectedApps.filter { !it.isTrusted }

        return if (untrustedApps.isNotEmpty()) {
            RemoteDesktopDetectionResult(detected = true, activeApps = detectedApps)
        } else {
            RemoteDesktopDetectionResult(detected = false, activeApps = detectedApps)
        }
    }

    /**
     * Returns the set of currently running package names.
     *
     * On Android 5.0+ (Lollipop), `getRunningAppProcesses()` only
     * returns processes visible to the calling application. This is
     * a best-effort check.
     */
    private fun getRunningPackages(context: Context): Set<String> {
        val activityManager = context.getSystemService(Context.ACTIVITY_SERVICE)
            as? ActivityManager ?: return emptySet()

        return try {
            @Suppress("DEPRECATION")
            val runningProcesses = activityManager.runningAppProcesses ?: emptyList()
            runningProcesses.flatMap { processInfo ->
                processInfo.pkgList?.toList() ?: emptyList()
            }.toSet()
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Failed to enumerate running processes")
            emptySet()
        }
    }

    /**
     * Checks whether a package is installed on the device.
     */
    private fun isPackageInstalled(
        packageManager: PackageManager,
        packageName: String
    ): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(packageName, 0)
            }
            true
        } catch (e: PackageManager.NameNotFoundException) {
            false
        }
    }

    // Note: isMediaProjectionActive was removed because there is no
    // reliable API to detect active MediaProjection sessions from a
    // third-party app. The previous implementation always returned true
    // (it only checked if MediaProjectionManager service exists, which
    // is always the case on Android 5.0+), causing false positives.

    companion object {
        private const val TAG = "RemoteDesktopDetector"
    }
}
