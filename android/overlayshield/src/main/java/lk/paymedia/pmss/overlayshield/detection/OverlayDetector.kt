/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield.detection

import android.app.ActivityManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * Detects screen overlay windows from foreign applications.
 *
 * Overlay windows (TYPE_APPLICATION_OVERLAY) can be used to intercept
 * user input or display fake UI elements over legitimate banking
 * interfaces. This detector identifies such overlays by:
 *
 * 1. Checking for apps holding the SYSTEM_ALERT_WINDOW permission.
 * 2. Verifying overlay-capable apps against system/whitelisted UIDs.
 * 3. Inspecting running app processes for overlay-capable applications.
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe and may be called from any thread.
 * Detection methods perform IPC calls to system services and should
 * not be called from the main thread.
 */
internal class OverlayDetector(
    private val context: Context
) {

    private val packageManager: PackageManager = context.packageManager
    private val activityManager: ActivityManager? =
        context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager

    /**
     * Performs a full overlay detection scan.
     *
     * Enumerates applications that hold the SYSTEM_ALERT_WINDOW
     * permission, are not part of the system image or whitelisted,
     * **and are currently running**. Merely having the permission
     * granted is not sufficient -- the app must be in the process
     * list to be considered an active overlay threat.
     *
     * @return A list of [OverlayInfo] entries for each detected
     *     non-system overlay-capable application that is running.
     */
    fun detect(): List<OverlayInfo> {
        val detectedOverlays = mutableListOf<OverlayInfo>()

        try {
            // Only consider apps that are currently running
            val runningPackages = getRunningPackageNames()
            val overlayApps = findOverlayCapableApps()
            for (app in overlayApps) {
                if (!isSystemApp(app) &&
                    isOverlayActiveOrGranted(app.packageName) &&
                    runningPackages.contains(app.packageName)
                ) {
                    detectedOverlays.add(
                        OverlayInfo(
                            packageName = app.packageName,
                            uid = app.uid,
                            isSystemApp = false,
                            hasDrawOverlayPermission = true
                        )
                    )
                }
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error during overlay detection scan", e)
        }

        return detectedOverlays
    }

    /**
     * Checks whether any non-system application currently has
     * overlay permission granted and is running.
     *
     * This is a lightweight check suitable for periodic polling.
     *
     * @return `true` if a potentially malicious overlay is detected.
     */
    fun hasActiveOverlays(): Boolean {
        return try {
            val runningProcesses = getRunningAppProcesses()
            runningProcesses.any { processInfo ->
                val packageName = processInfo.processName.split(":").firstOrNull() ?: processInfo.processName
                try {
                    val appInfo = packageManager.getApplicationInfo(packageName, 0)
                    !isSystemApp(appInfo) && isOverlayActiveOrGranted(packageName)
                } catch (e: PackageManager.NameNotFoundException) {
                    false
                }
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error checking active overlays", e)
            false
        }
    }

    /**
     * Returns the list of packages that hold the SYSTEM_ALERT_WINDOW
     * permission, either granted at install time or via runtime grant.
     *
     * @return List of [ApplicationInfo] for overlay-capable apps.
     */
    internal fun findOverlayCapableApps(): List<ApplicationInfo> {
        val result = mutableListOf<ApplicationInfo>()

        try {
            val installedApps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getInstalledApplications(
                    PackageManager.ApplicationInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getInstalledApplications(0)
            }

            for (app in installedApps) {
                if (hasOverlayPermission(app.packageName)) {
                    result.add(app)
                }
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error enumerating overlay-capable apps", e)
        }

        return result
    }

    /**
     * Checks if a given package has the SYSTEM_ALERT_WINDOW permission
     * granted, considering both runtime and install-time grants.
     *
     * @param packageName The package to check.
     * @return `true` if the package can draw overlays.
     */
    private fun hasOverlayPermission(packageName: String): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                // On API 23+, check via Settings.canDrawOverlays for our own app,
                // or check the permission grant state for others
                val permissionState = packageManager.checkPermission(
                    android.Manifest.permission.SYSTEM_ALERT_WINDOW,
                    packageName
                )
                permissionState == PackageManager.PERMISSION_GRANTED
            } else {
                val permissionState = packageManager.checkPermission(
                    android.Manifest.permission.SYSTEM_ALERT_WINDOW,
                    packageName
                )
                permissionState == PackageManager.PERMISSION_GRANTED
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Could not check overlay permission for $packageName")
            false
        }
    }

    /**
     * Checks whether the overlay permission is actively granted for
     * a package using the Settings API (API 23+).
     *
     * @param packageName The package to check.
     * @return `true` if overlay is granted or cannot be determined.
     */
    private fun isOverlayActiveOrGranted(packageName: String): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                // For foreign packages, we check if the permission is granted
                val permResult = packageManager.checkPermission(
                    android.Manifest.permission.SYSTEM_ALERT_WINDOW,
                    packageName
                )
                permResult == PackageManager.PERMISSION_GRANTED
            } else {
                // Pre-M: permission is granted at install time
                hasOverlayPermission(packageName)
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Could not check overlay active state for $packageName")
            false
        }
    }

    /**
     * Determines whether the application is a system app.
     *
     * System apps are pre-installed on the device or are part of
     * the system image and are generally trusted.
     *
     * @param appInfo The application info to check.
     * @return `true` if the application is a system app.
     */
    internal fun isSystemApp(appInfo: ApplicationInfo): Boolean {
        return (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
            (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
    }

    /**
     * Gets the list of currently running application processes.
     *
     * On newer Android versions, this may only return the calling
     * app's own processes due to privacy restrictions.
     *
     * @return List of running process info.
     */
    private fun getRunningAppProcesses(): List<ActivityManager.RunningAppProcessInfo> {
        return try {
            activityManager?.runningAppProcesses ?: emptyList()
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Could not enumerate running processes")
            emptyList()
        }
    }

    /**
     * Returns the set of package names for currently running processes.
     *
     * @return Set of package names.
     */
    private fun getRunningPackageNames(): Set<String> {
        return try {
            val runningProcesses = activityManager?.runningAppProcesses ?: return emptySet()
            runningProcesses.mapNotNull { processInfo ->
                processInfo.processName?.split(":")?.firstOrNull()
            }.toSet()
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Could not enumerate running packages")
            emptySet()
        }
    }

    /**
     * Describes a detected overlay-capable application.
     *
     * @property packageName The package name of the overlay app.
     * @property uid The UID of the overlay application.
     * @property isSystemApp Whether the app is a system application.
     * @property hasDrawOverlayPermission Whether the app holds the
     *     SYSTEM_ALERT_WINDOW permission.
     */
    data class OverlayInfo(
        val packageName: String,
        val uid: Int,
        val isSystemApp: Boolean,
        val hasDrawOverlayPermission: Boolean
    )

    companion object {
        private const val TAG = "OverlayDetector"
    }
}
