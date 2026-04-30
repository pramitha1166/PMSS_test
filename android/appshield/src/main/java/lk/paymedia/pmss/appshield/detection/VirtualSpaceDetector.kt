/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield.detection

import android.app.ActivityManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import lk.paymedia.pmss.core.util.PMSSLogger
import java.io.File

/**
 * Result of virtual space / dual app detection.
 *
 * @property detected Whether the app is running inside a virtual space.
 * @property signals Human-readable list of detected indicators.
 * @property score Confidence score from 0 (definitely cloned) to 100 (clean).
 * @property virtualSpaceApp Package name of the detected virtual space host,
 *   or `null` if detected via heuristics without identifying the host.
 */
data class VirtualSpaceResult(
    val detected: Boolean,
    val signals: List<String>,
    val score: Int,
    val virtualSpaceApp: String?
)

/**
 * Detects when the app is running inside a virtual space, cloned
 * environment, or dual-app container.
 *
 * Virtual space apps (Parallel Space, Dual Space, VMOS, VirtualXposed,
 * etc.) allow users to run a second copy of any app inside a sandboxed
 * environment. Attackers use these to bypass banking security controls:
 *
 * - The cloned app runs under the virtual host's UID, not its own
 * - Root/Xposed detection may fail inside the container
 * - Device fingerprinting returns the container's values, not the real device
 * - Certificate pinning and integrity checks may be circumvented
 *
 * ## Detection Signals
 *
 * 1. **Known virtual space packages installed** -- checks for ~25 known
 *    cloning/virtual-space apps on the device.
 * 2. **Private directory path anomaly** -- the app's data directory
 *    path contains another app's package name (e.g., `/data/user/0/
 *    com.lbe.parallel/virtual/...`).
 * 3. **UID anomaly** -- the app's UID does not match what the system
 *    would normally assign (base UID + app ID offset).
 * 4. **Process name mismatch** -- the running process name differs
 *    from the declared package name.
 * 5. **Files directory path anomaly** -- similar to private dir check
 *    but using [Context.getFilesDir].
 * 6. **Proc-self analysis** -- checks `/proc/self/maps` and cgroup for
 *    virtual space host signatures.
 *
 * ## Scoring
 *
 * - 0 signals: score 100 (clean)
 * - 1 signal: score 40
 * - 2+ signals: score 0
 *
 * Detection threshold: 1 signal (any single indicator is sufficient
 * because virtual space indicators are highly reliable).
 *
 * ## Thread Safety
 *
 * This class is stateless and safe to call from any thread.
 */
object VirtualSpaceDetector {

    private const val TAG = "VirtualSpaceDetector"

    /**
     * Known virtual space, dual-app, and app cloning packages.
     *
     * This list covers the most commonly used virtual space apps
     * on Android. Each is a genuine app-cloning tool that can host
     * other apps inside an isolated sandbox.
     */
    private val VIRTUAL_SPACE_PACKAGES = listOf(
        // Parallel Space family
        "com.lbe.parallel.intl",             // Parallel Space (international)
        "com.lbe.parallel.intl.arm64",       // Parallel Space (64-bit)
        "com.parallel.space",                // Parallel Space Lite
        "com.parallel.space.lite",           // Parallel Space Lite (alt)

        // Dual Space family
        "com.ludashi.dualspace",             // Dual Space
        "com.newtech.dualspace",             // Dual Space (rebranded)
        "com.excelliance.dualaid",           // Dual Aid

        // VirtualXposed / VirtualApp
        "io.va.exposed",                     // VirtualXposed
        "com.polestar.super.clone",          // Super Clone
        "com.polestar.domultiple",           // DO Multiple Accounts

        // VMOS and virtual machines
        "com.vmos.pro",                      // VMOS Pro
        "com.vmos.glb",                      // VMOS Global
        "com.vphonegaga.titan",              // VPhoneGaGa

        // 2Accounts / Multiple Accounts
        "com.excean.dual",                   // 2Accounts
        "com.trendmicro.tmas",              // clone apps
        "com.jumobile.smartapp.dual",        // Smart Dual App

        // Multi Parallel
        "com.jiubang.commerce.buynow",       // Multi Parallel

        // App Cloner
        "com.applisto.appcloner",            // App Cloner
        "com.applisto.appcloner.premium",    // App Cloner Premium

        // Samsung/OEM dual messengers use system-level work profiles,
        // which is fundamentally different from virtual space apps.
        // They are NOT included here to avoid false positives on
        // Samsung, Xiaomi, OnePlus, etc. dual-messenger features.

        // Island / Shelter (work profile managers)
        // These are NOT virtual spaces but work-profile managers.
        // NOT included to avoid false positives.

        // Misc
        "com.cloneapp.parallelspace",        // Clone App
        "com.excelliance.multiaccounts",     // Multi Accounts
        "com.zhiliaoapp.musically.go",       // TikTok Lite clone helper
        "info.nicehash.clone"                // NiceHash clone
    )

    /**
     * Known path segments that indicate a virtual space host directory.
     */
    private val VIRTUAL_PATH_INDICATORS = listOf(
        "/virtual/",
        "/parallel/",
        "/clone/",
        "/dual/",
        "/exposed/",
        "com.lbe.parallel",
        "com.ludashi.dualspace",
        "io.va.exposed",
        "com.polestar.super.clone",
        "com.polestar.domultiple",
        "com.vmos.pro",
        "com.applisto.appcloner",
        "com.excelliance.dualaid",
        "com.excean.dual"
    )

    /**
     * Runs all virtual space detection signals and returns a result.
     *
     * @param context The application [Context].
     * @return [VirtualSpaceResult] with detection status and signals.
     */
    fun detect(context: Context): VirtualSpaceResult {
        val signals = mutableListOf<String>()
        var detectedHost: String? = null

        // Signal 1: Check for known virtual space apps installed
        val installedVirtualApps = checkInstalledVirtualSpaceApps(context, signals)
        if (installedVirtualApps.isNotEmpty()) {
            detectedHost = installedVirtualApps.first()
        }

        // Signal 2: Check private directory path for anomalies
        checkPrivateDirectoryPath(context, signals)

        // Signal 3: Check UID anomaly
        checkUidAnomaly(context, signals)

        // Signal 4: Check process name mismatch
        checkProcessNameMismatch(context, signals)

        // Signal 5: Check files directory path
        checkFilesDirectoryPath(context, signals)

        // Signal 6: Check /proc/self for virtual space traces
        checkProcSelf(context, signals)

        val signalCount = signals.size
        val score = calculateScore(signalCount)
        val detected = signalCount >= DETECTION_THRESHOLD

        if (detected) {
            PMSSLogger.w(TAG, "Virtual space detected with $signalCount signal(s)")
        } else {
            PMSSLogger.d(TAG, "No virtual space indicators found")
        }

        return VirtualSpaceResult(
            detected = detected,
            signals = signals.toList(),
            score = score,
            virtualSpaceApp = if (detected) detectedHost else null
        )
    }

    /**
     * Checks whether any known virtual space apps are installed.
     *
     * @return List of detected virtual space package names.
     */
    private fun checkInstalledVirtualSpaceApps(
        context: Context,
        signals: MutableList<String>
    ): List<String> {
        val detected = mutableListOf<String>()
        val pm = context.packageManager

        for (pkg in VIRTUAL_SPACE_PACKAGES) {
            try {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(pkg, 0)
                signals.add("Virtual space app installed: $pkg")
                detected.add(pkg)
                PMSSLogger.d(TAG, "Virtual space app found: $pkg")
            } catch (_: PackageManager.NameNotFoundException) {
                // Not installed — expected on clean devices
            } catch (e: Exception) {
                PMSSLogger.d(TAG, "Error checking package $pkg: ${e.message}")
            }
        }

        // Also check running processes for virtual space apps
        try {
            val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            am?.runningAppProcesses?.forEach { processInfo ->
                val processName = processInfo.processName
                for (pkg in VIRTUAL_SPACE_PACKAGES) {
                    if (processName.startsWith(pkg)) {
                        if (pkg !in detected) {
                            signals.add("Virtual space app running: $processName")
                            detected.add(pkg)
                        }
                    }
                }
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Failed to check running processes: ${e.message}")
        }

        return detected
    }

    /**
     * Checks whether the app's private data directory path contains
     * another package's path segment — a strong indicator that the
     * app is running inside a virtual container.
     *
     * On a normal device, the path is `/data/user/0/<our_package>/`.
     * Inside a virtual space, it becomes something like:
     * `/data/user/0/com.lbe.parallel/virtual/data/user/0/<our_package>/`
     */
    private fun checkPrivateDirectoryPath(
        context: Context,
        signals: MutableList<String>
    ) {
        try {
            val dataDir = context.applicationInfo.dataDir
            val packageName = context.packageName

            // The data dir should end with our package name.
            // If it contains additional path segments from another package,
            // we're likely inside a virtual container.
            for (indicator in VIRTUAL_PATH_INDICATORS) {
                if (dataDir.contains(indicator, ignoreCase = true)) {
                    signals.add("Data directory contains virtual path indicator: $indicator (path=$dataDir)")
                    PMSSLogger.d(TAG, "Virtual path in dataDir: $dataDir")
                    return
                }
            }

            // Check if the path has an unexpected nesting level
            // Normal: /data/user/0/com.example.app
            // Virtual: /data/user/0/com.lbe.parallel/virtual/data/user/0/com.example.app
            val segments = dataDir.split("/").filter { it.isNotEmpty() }
            if (segments.size > 5) {
                // More than 5 segments (data, user, 0, com, example, app) is suspicious
                // Check if a known virtual space package appears in the path
                for (pkg in VIRTUAL_SPACE_PACKAGES) {
                    if (dataDir.contains(pkg)) {
                        signals.add("Data directory nested inside virtual space app: $pkg")
                        return
                    }
                }
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Failed to check data directory: ${e.message}")
        }
    }

    /**
     * Checks for UID anomaly.
     *
     * Android assigns UIDs starting at 10000 for regular apps.
     * Inside a virtual space, the cloned app shares the host's UID,
     * which means `myUid()` returns the host's UID rather than the
     * one assigned to the app's actual package in the system.
     *
     * We compare the running process UID against the expected UID
     * from PackageManager. If they differ, the app is virtualized.
     */
    private fun checkUidAnomaly(
        context: Context,
        signals: MutableList<String>
    ) {
        try {
            val actualUid = Process.myUid()

            @Suppress("DEPRECATION")
            val packageInfo = context.packageManager.getPackageInfo(
                context.packageName, 0
            )
            val expectedUid = packageInfo.applicationInfo?.uid ?: return

            // Inside a virtual space, PackageManager may report the
            // virtual UID or the host's UID. However, the actual
            // process UID is always the host's UID. If they differ
            // significantly, this is a strong virtual space indicator.
            if (actualUid != expectedUid) {
                signals.add("UID mismatch: process=$actualUid, expected=$expectedUid")
                PMSSLogger.d(TAG, "UID anomaly: actual=$actualUid, expected=$expectedUid")
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Failed UID check: ${e.message}")
        }
    }

    /**
     * Checks if the running process name matches the declared package name.
     *
     * In a virtual space, the process might be named after the virtual
     * space host rather than the actual app package.
     */
    private fun checkProcessNameMismatch(
        context: Context,
        signals: MutableList<String>
    ) {
        try {
            val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                ?: return
            val myPid = Process.myPid()
            val myPackage = context.packageName

            am.runningAppProcesses?.forEach { processInfo ->
                if (processInfo.pid == myPid) {
                    val processName = processInfo.processName
                    // The process name should start with our package name
                    if (!processName.startsWith(myPackage)) {
                        signals.add("Process name mismatch: process=$processName, expected=$myPackage")
                        PMSSLogger.d(TAG, "Process name anomaly: $processName != $myPackage")
                    }
                    return@forEach
                }
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Failed process name check: ${e.message}")
        }
    }

    /**
     * Checks the files directory for virtual space indicators.
     *
     * Similar to [checkPrivateDirectoryPath] but uses [Context.getFilesDir]
     * which may reveal different path patterns.
     */
    private fun checkFilesDirectoryPath(
        context: Context,
        signals: MutableList<String>
    ) {
        try {
            val filesDir = context.filesDir.absolutePath

            for (indicator in VIRTUAL_PATH_INDICATORS) {
                if (filesDir.contains(indicator, ignoreCase = true)) {
                    signals.add("Files directory contains virtual path indicator: $indicator")
                    PMSSLogger.d(TAG, "Virtual path in filesDir: $filesDir")
                    return
                }
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Failed to check files directory: ${e.message}")
        }
    }

    /**
     * Analyses /proc/self/maps and /proc/self/cgroup for virtual
     * space host library signatures.
     *
     * When an app runs inside a virtual space, the memory maps contain
     * references to the host app's libraries and the cgroup may show
     * the host's package path instead of the app's own.
     */
    private fun checkProcSelf(
        context: Context,
        signals: MutableList<String>
    ) {
        val myPackage = context.packageName

        // Check /proc/self/cgroup for the host's package name
        try {
            val cgroupFile = File("/proc/self/cgroup")
            if (cgroupFile.canRead()) {
                val content = cgroupFile.readText()
                // In a virtual space, cgroup shows the host's package
                for (pkg in VIRTUAL_SPACE_PACKAGES) {
                    if (content.contains(pkg)) {
                        signals.add("Cgroup contains virtual space host: $pkg")
                        PMSSLogger.d(TAG, "Virtual space host in cgroup: $pkg")
                        return
                    }
                }
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Failed to read cgroup: ${e.message}")
        }

        // Check /proc/self/maps for virtual space host libraries
        try {
            val mapsFile = File("/proc/self/maps")
            if (mapsFile.canRead()) {
                mapsFile.useLines { lines ->
                    for (line in lines) {
                        for (pkg in VIRTUAL_SPACE_PACKAGES) {
                            if (line.contains(pkg)) {
                                signals.add("Process maps contain virtual space host library: $pkg")
                                PMSSLogger.d(TAG, "Virtual space host in maps: $pkg")
                                return
                            }
                        }
                    }
                }
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Failed to read maps: ${e.message}")
        }
    }

    /**
     * Calculates a trust score based on the number of triggered signals.
     */
    private fun calculateScore(signalCount: Int): Int {
        return when {
            signalCount == 0 -> 100
            signalCount == 1 -> 40
            else -> 0
        }
    }

    /** Detection threshold: 1 signal is sufficient. */
    private const val DETECTION_THRESHOLD = 1
}
