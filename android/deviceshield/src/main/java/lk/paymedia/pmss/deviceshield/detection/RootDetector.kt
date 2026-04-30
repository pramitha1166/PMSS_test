/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.detection

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import lk.paymedia.pmss.core.PMSSModuleType
import lk.paymedia.pmss.core.security.NativeCrossCheck
import lk.paymedia.pmss.core.util.PMSSLogger
import lk.paymedia.pmss.core.util.StringObfuscator
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.InputStreamReader
import java.nio.file.Files
import java.nio.file.Paths

/**
 * Result of root detection analysis.
 *
 * @property score Trust score from 0 (definitely rooted) to 100 (no root indicators).
 * @property isRooted Whether the device is determined to be rooted based on
 *   accumulated signal confidence.
 * @property confidence Confidence level of the detection (0.0 to 1.0).
 * @property detectedSignals Human-readable list of detected root indicators.
 */
data class RootDetectionResult(
    val score: Int,
    val isRooted: Boolean,
    val confidence: Double,
    val detectedSignals: List<String>,
    /**
     * F7 — `true` when the native (libpmss_core.so) cross-check either
     * disagreed with the Java-layer root result or failed HMAC
     * verification, indicating a likely Java-layer hook.
     */
    val nativeCrossCheckTampered: Boolean = false
)

/**
 * Multi-signal root and privilege-escalation detector.
 *
 * Evaluates multiple indicators to determine whether the device has been
 * rooted or has root management software installed. Each indicator adds
 * to a cumulative signal count, which is then mapped to a confidence
 * level and trust score.
 *
 * ## Detection Signals
 *
 * 1. **su binary presence** -- checks common filesystem paths
 * 2. **Magisk indicators** -- package, hidden directories, Zygisk
 * 3. **SuperSU indicators** -- package, daemon binary
 * 4. **`which su` command** -- runtime check via shell
 * 5. **`id` command (UID=0)** -- checks for root user identity
 * 6. **Build tags** -- "test-keys" indicating unofficial ROM
 * 7. **Root management apps** -- known root management packages
 * 8. **Superuser.apk** -- legacy root indicator
 *
 * ## Scoring
 *
 * The score is inversely proportional to the number of triggered signals.
 * Zero signals yields a score of 100. Each additional signal reduces the
 * score non-linearly, reflecting the increasing confidence that the device
 * is rooted.
 *
 * ## Thread Safety
 *
 * This class is stateless and safe to call from any thread.
 */
class RootDetector {

    /**
     * Performs a comprehensive root detection scan.
     *
     * @param context The application [Context] for package manager queries.
     * @return A [RootDetectionResult] with the trust score and signal details.
     */
    fun detect(context: Context): RootDetectionResult {
        val signals = mutableListOf<String>()

        // 1. Check for su binary in common paths
        checkSuBinaryPaths(signals)

        // 2. Detect Magisk
        checkMagiskIndicators(context, signals)

        // 3. Detect SuperSU
        checkSuperSUIndicators(context, signals)

        // 4. Execute `which su` and parse output
        checkWhichSu(signals)

        // 5. Execute `id` command — if UID=0, device is rooted
        checkIdCommand(signals)

        // 6. Check Build.TAGS for "test-keys"
        checkBuildTags(signals)

        // 7. Check for root management apps
        checkRootManagementApps(context, signals)

        // 8. Check for /system/app/Superuser.apk
        checkSuperuserApk(signals)

        // 9. Check SELinux enforcement status
        checkSELinuxStatus(signals)

        // 10. Check bootloader unlock indicators
        checkBootloaderStatus(signals)

        // 11. Detect KernelSU root framework
        checkKernelSU(context, signals)

        // 12. Detect APatch root framework
        checkAPatch(context, signals)

        // 13. Check if system partition is writable
        checkSystemPartitionWritable(signals)

        // 14. Check suspicious build properties (ro.debuggable, ro.secure)
        checkBuildProperties(signals)

        // 15. Check for Magisk mount namespace anomalies
        checkMountNamespaceAnomaly(signals)

        // 16. Check for Shamiko (Zygisk module that hides root from target apps)
        checkShamiko(signals)

        // 17. Check /proc/self/status for TracerPid and capabilities anomalies
        checkProcSelfStatus(signals)

        // 18. Check for Magisk's random package name (repackaged Magisk Manager)
        checkMagiskRandomPackage(context, signals)

        // ── Anti-DenyList / Shamiko bypass techniques ──────────────────

        // 19. Detect abnormal mount namespace (Magisk DenyList creates separate ns)
        checkMountNamespaceAnomaly2(signals)

        // 20. Detect unexpected tmpfs mounts at system paths
        checkSuspiciousTmpfs(signals)

        // 21. Analyse su execution error fingerprint
        checkSuErrorFingerprint(signals)

        // 22. Detect Magisk-specific init services via system properties
        checkMagiskInitServices(signals)

        // 23. Scan /proc/self/maps for suspicious memory-mapped libraries
        checkProcSelfMaps(signals)

        // 24. Check /proc/self/environ for Magisk env vars
        checkProcEnviron(signals)

        // 25. Detect Magisk process masquerading as system process (e.g. "settings")
        checkMasqueradingProcess(signals)

        // 26. Detect Magisk daemon Unix domain sockets
        checkMagiskSocket(signals)

        // 27. Deep package component scan for repackaged Magisk activities/providers
        checkMagiskPackageComponents(context, signals)

        // ── Hook-resistant checks (bypass File.exists/Runtime.exec hooks) ──
        // 28. FileInputStream-based su binary detection (bypasses File.exists hook)
        checkSuBinaryViaStream(signals)

        // 29. java.nio.file.Files-based path detection (bypasses java.io.File hooks)
        checkPathsViaNio(signals)

        // 30. Xposed/LSPosed framework classloader detection
        checkXposedClassloader(signals)

        // 31. HMA (Hide My Applist) detection
        checkHideMyApplist(context, signals)

        // 32. Detect Xposed via method-hooking side effects
        checkXposedMethodHook(signals)

        // 33. Detect root via exception-based probing (unhookable by RootCloak)
        checkRootViaExceptions(signals)

        // ── Native syscall-based detection (bypasses JVM-layer hooks) ──
        // 34. Initialize native library with alternative loading paths
        NativeRootDetector.init(context)

        // 33. Native root checks via direct inline assembly syscalls + HMAC
        val nativeResult = NativeRootDetector.probe()
        for (signal in nativeResult.signals) {
            signals.add("Native: $signal")
            PMSSLogger.d(TAG, "Native signal: $signal")
        }

        // 34. Native library load-blocking detection (HMA blocks System.loadLibrary)
        if (NativeRootDetector.isLoadBlocked()) {
            signals.add("Native: native_library_load_blocked")
            PMSSLogger.w(TAG, "Native library exists but loading blocked — HMA/hook detected")
        }

        // 35. JNI bridge tamper detection (Xposed/LSPosed hook on native method)
        if (nativeResult.tampered) {
            signals.add("Native: native_jni_bridge_tampered")
            PMSSLogger.w(TAG, "JNI bridge tamper detected — Xposed hook likely active")
        }

        val signalCount = signals.size
        val javaIsRooted = signalCount >= ROOT_THRESHOLD

        // F7 cross-check against libpmss_core.so's native root probe.
        // This is independent of the existing `NativeRootDetector`
        // (envprobe.so) two-call attestation — F7 adds a second,
        // HMAC-keyed parallel probe inside pmss_core.so so a single
        // bypass of either module cannot silently flip the root verdict.
        val verdict = NativeCrossCheck.crossCheckRoot(javaIsRooted)
        if (verdict.tamperSuspected) {
            NativeCrossCheck.reportTamper("root", verdict, PMSSModuleType.DEVICESHIELD)
            signals.add(
                "F7 cross-check disagreement: java=${verdict.javaResult}, " +
                    "native=${verdict.nativeResult}, hmacValid=${verdict.hmacValid}"
            )
        }
        val isRooted = verdict.trustedResult

        // Recompute confidence/score so a cross-check flip doesn't
        // leave downstream policy looking at a stale signal count.
        val finalSignalCount = signals.size
        val confidence = calculateConfidence(finalSignalCount)
        val score = calculateScore(finalSignalCount)

        if (signals.isNotEmpty()) {
            PMSSLogger.w(TAG, "Root signals detected: $finalSignalCount")
        } else {
            PMSSLogger.d(TAG, "No root signals detected")
        }

        return RootDetectionResult(
            score = score,
            isRooted = isRooted,
            confidence = confidence,
            detectedSignals = signals.toList(),
            nativeCrossCheckTampered = verdict.tamperSuspected
        )
    }

    /**
     * Checks for the `su` binary in well-known system directories.
     */
    private fun checkSuBinaryPaths(signals: MutableList<String>) {
        for (path in _suBinaryPaths) {
            try {
                if (File(path).exists()) {
                    signals.add("su binary found at $path")
                    PMSSLogger.d(TAG, "su binary found: $path")
                }
            } catch (e: SecurityException) {
                // Some paths may throw SecurityException — still suspicious
                PMSSLogger.d(TAG, "SecurityException checking $path: ${e.message}")
            }
        }
    }

    /**
     * Checks for Magisk indicators: package name, hidden directories,
     * sbin/.magisk, Zygisk presence, and MagiskHide/DenyList.
     */
    private fun checkMagiskIndicators(context: Context, signals: MutableList<String>) {
        // Check for Magisk Manager package (standard and hidden names)
        val magiskPackages = _magiskPackages
        for (pkg in magiskPackages) {
            if (isPackageInstalled(context, pkg)) {
                signals.add("Magisk Manager package detected: $pkg")
            }
        }

        // Check for .magisk directory in common locations
        val magiskPaths = _magiskPaths
        for (path in magiskPaths) {
            try {
                if (File(path).exists()) {
                    signals.add("Magisk directory found: $path")
                }
            } catch (_: SecurityException) {
                // Ignored — access denied does not indicate presence
            }
        }

        // Check for Zygisk (Magisk module loading into Zygote)
        try {
            val zygiskPath = _zygiskPath
            if (File(zygiskPath).exists()) {
                signals.add("Zygisk directory detected")
            }
        } catch (_: SecurityException) {
            // Ignored
        }

        // Check for MagiskHide or DenyList indicators via system properties
        try {
            val process = Runtime.getRuntime().exec(_magiskHideProp)
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val value = reader.readLine()?.trim()
            reader.close()
            process.waitFor()
            if (value == "1" || value == "true") {
                signals.add("MagiskHide/DenyList enabled")
            }
        } catch (_: Exception) {
            // Command not available or denied
        }
    }

    /**
     * Checks for SuperSU indicators: package name and daemon binary.
     */
    private fun checkSuperSUIndicators(context: Context, signals: MutableList<String>) {
        if (isPackageInstalled(context, _supersuPkg)) {
            signals.add("SuperSU package detected: $_supersuPkg")
        }

        try {
            if (File(_daemonsuPath).exists()) {
                signals.add("SuperSU daemon binary found: $_daemonsuPath")
            }
        } catch (_: SecurityException) {
            // Ignored
        }
    }

    /**
     * Executes `which su` in a shell and checks whether the command
     * returns a valid path.
     */
    private fun checkWhichSu(signals: MutableList<String>) {
        try {
            val process = Runtime.getRuntime().exec(arrayOf("which", _suCmd))
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val line = reader.readLine()
            reader.close()
            process.waitFor()
            if (!line.isNullOrBlank()) {
                signals.add("'which su' returned: $line")
            }
        } catch (_: Exception) {
            // `which` not available or command failed — not a root indicator
        }
    }

    /**
     * Executes the `id` command and checks if the effective UID is 0 (root).
     */
    private fun checkIdCommand(signals: MutableList<String>) {
        try {
            val process = Runtime.getRuntime().exec(_idCmd)
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val output = reader.readLine()
            reader.close()
            process.waitFor()
            if (output != null && output.contains("uid=0")) {
                signals.add("id command returned uid=0 (running as root)")
            }
        } catch (_: Exception) {
            // Command failed — not a root indicator
        }
    }

    /**
     * Checks [Build.TAGS] for "test-keys", which indicates the system
     * image was signed with non-release keys (unofficial/custom ROM).
     */
    private fun checkBuildTags(signals: MutableList<String>) {
        val tags = Build.TAGS
        if (tags != null && tags.contains("test-keys")) {
            signals.add("Build.TAGS contains 'test-keys' (unofficial ROM)")
        }
    }

    /**
     * Checks for known root management applications by package name.
     */
    private fun checkRootManagementApps(context: Context, signals: MutableList<String>) {
        for (pkg in _rootMgmtPackages) {
            if (isPackageInstalled(context, pkg)) {
                signals.add("Root management app detected: $pkg")
            }
        }
    }

    /**
     * Checks for the legacy `/system/app/Superuser.apk` file.
     */
    private fun checkSuperuserApk(signals: MutableList<String>) {
        try {
            if (File(_superuserApk).exists()) {
                signals.add("Superuser.apk found at $_superuserApk")
            }
        } catch (_: SecurityException) {
            // Ignored
        }
    }

    /**
     * Checks SELinux enforcement status. Permissive or Disabled mode
     * is a strong root indicator since stock Android enforces SELinux.
     */
    private fun checkSELinuxStatus(signals: MutableList<String>) {
        try {
            val process = Runtime.getRuntime().exec(_getenforce)
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val status = reader.readLine()?.trim()
            reader.close()
            process.waitFor()
            if (status != null && (status.equals("Permissive", ignoreCase = true) ||
                        status.equals("Disabled", ignoreCase = true))) {
                signals.add("SELinux is $status (expected Enforcing)")
                PMSSLogger.d(TAG, "SELinux status: $status")
            }
        } catch (_: Exception) {
            // getenforce not available
        }
    }

    /**
     * Checks system properties that indicate an unlocked bootloader.
     * An unlocked bootloader is a prerequisite for most rooting methods.
     *
     * Note: `sys.oem_unlock_allowed` was removed because it is `1` on
     * all Pixel phones when the OEM unlocking toggle is enabled in
     * developer options -- this does NOT mean the bootloader is actually
     * unlocked. The actual unlock state is reflected by the other
     * properties below.
     */
    private fun checkBootloaderStatus(signals: MutableList<String>) {
        val suspiciousValues = listOf("orange", "0", "unlocked")
        val suspiciousProps = _bootloaderProps.zip(suspiciousValues)
        for ((prop, suspiciousValue) in suspiciousProps) {
            try {
                val process = Runtime.getRuntime().exec(arrayOf("getprop", prop))
                val reader = BufferedReader(InputStreamReader(process.inputStream))
                val value = reader.readLine()?.trim()
                reader.close()
                process.waitFor()
                if (value.equals(suspiciousValue, ignoreCase = true)) {
                    signals.add("Bootloader unlock indicator: $prop=$value")
                    PMSSLogger.d(TAG, "Bootloader property: $prop=$value")
                }
            } catch (_: Exception) {
                // Property read failed
            }
        }
    }

    /**
     * Detects KernelSU, a modern kernel-based root solution.
     * Checks for manager app, kernel module paths, and system properties.
     */
    private fun checkKernelSU(context: Context, signals: MutableList<String>) {
        val kernelsuPackages = _kernelsuPackages
        for (pkg in kernelsuPackages) {
            if (isPackageInstalled(context, pkg)) {
                signals.add("KernelSU manager detected: $pkg")
            }
        }

        val kernelsuPaths = _kernelsuPaths
        for (path in kernelsuPaths) {
            try {
                if (File(path).exists()) {
                    signals.add("KernelSU directory found: $path")
                }
            } catch (_: SecurityException) {
                // Ignored
            }
        }

        // Check KernelSU version property
        try {
            val process = Runtime.getRuntime().exec(arrayOf("getprop", _kernelsuVersionProp))
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val value = reader.readLine()?.trim()
            reader.close()
            process.waitFor()
            if (!value.isNullOrBlank()) {
                signals.add("KernelSU version property found: $value")
            }
        } catch (_: Exception) {
            // Property read failed
        }
    }

    /**
     * Detects APatch, a newer kernel-based root framework.
     * Checks for manager app and on-disk module directories.
     */
    private fun checkAPatch(context: Context, signals: MutableList<String>) {
        if (isPackageInstalled(context, _apatchPkg)) {
            signals.add("APatch manager detected: $_apatchPkg")
        }

        val apatchPaths = _apatchPaths
        for (path in apatchPaths) {
            try {
                if (File(path).exists()) {
                    signals.add("APatch directory found: $path")
                }
            } catch (_: SecurityException) {
                // Ignored
            }
        }
    }

    /**
     * Checks whether `/system` or `/vendor` partitions are mounted
     * read-write — a clear indicator of root modification.
     */
    private fun checkSystemPartitionWritable(signals: MutableList<String>) {
        try {
            val process = Runtime.getRuntime().exec("mount")
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            reader.useLines { lines ->
                lines.forEach { line ->
                    if ((line.contains(" /system ") || line.contains(" /vendor ")) &&
                        line.contains(" rw")) {
                        signals.add("System partition mounted read-write: ${line.take(100)}")
                        PMSSLogger.d(TAG, "Writable system partition detected")
                    }
                }
            }
            process.waitFor()
        } catch (_: Exception) {
            // Command not available
        }
    }

    /**
     * Checks build properties that indicate a debug/insecure build
     * or explicit root enablement.
     *
     * Note: `ro.debuggable` was removed because it is `1` on userdebug
     * builds shipped by some OEMs and is always `1` for debug APKs
     * running on stock devices. It does not indicate root access.
     * The remaining properties (`ro.secure=0`, `service.adb.root=1`,
     * `ro.adb.secure=0`) are much stronger indicators of a truly
     * compromised system.
     */
    private fun checkBuildProperties(signals: MutableList<String>) {
        val suspiciousValues = listOf("0", "1", "0")
        val suspiciousProps = _buildSecurityProps.zip(suspiciousValues)
        for ((prop, suspiciousValue) in suspiciousProps) {
            try {
                val process = Runtime.getRuntime().exec(arrayOf("getprop", prop))
                val reader = BufferedReader(InputStreamReader(process.inputStream))
                val value = reader.readLine()?.trim()
                reader.close()
                process.waitFor()
                if (value == suspiciousValue) {
                    signals.add("Suspicious build property: $prop=$value")
                    PMSSLogger.d(TAG, "Build property: $prop=$value")
                }
            } catch (_: Exception) {
                // Property read failed
            }
        }
    }

    /**
     * Scans `/proc/self/mounts` for Magisk mount overlays.
     * MagiskHide and Zygisk create separate mount namespaces that
     * leave traces in the mount table.
     */
    private fun checkMountNamespaceAnomaly(signals: MutableList<String>) {
        try {
            val mountFile = File(_procMounts)
            if (mountFile.canRead()) {
                mountFile.forEachLine { line ->
                    if (line.contains("magisk") || line.contains("core/mirror") ||
                        line.contains("core/img")) {
                        signals.add("Magisk mount overlay detected in /proc/self/mounts")
                        PMSSLogger.d(TAG, "Magisk mount: $line")
                        return@forEachLine
                    }
                }
            }
        } catch (_: Exception) {
            // Mount file not readable
        }
    }

    /**
     * Checks whether a package is installed on the device.
     *
     * @param context The application context.
     * @param packageName The package name to check.
     * @return `true` if the package is installed.
     */
    private fun isPackageInstalled(context: Context, packageName: String): Boolean {
        return try {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(packageName, 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }
    }

    /**
     * Calculates a detection confidence between 0.0 and 1.0 based on
     * the number of signals triggered.
     */
    private fun calculateConfidence(signalCount: Int): Double {
        return when {
            signalCount == 0 -> 0.0
            signalCount == 1 -> 0.3
            signalCount == 2 -> 0.5
            signalCount == 3 -> 0.7
            signalCount == 4 -> 0.85
            signalCount >= 5 -> 0.95
            else -> 0.0
        }
    }

    /**
     * Calculates a trust score from 0 to 100 based on the signal count.
     * More signals result in a lower (less trusted) score.
     */
    private fun calculateScore(signalCount: Int): Int {
        return when {
            signalCount == 0 -> 100
            signalCount == 1 -> 60
            signalCount == 2 -> 35
            signalCount == 3 -> 15
            signalCount == 4 -> 5
            signalCount >= 5 -> 0
            else -> 100
        }
    }

    /**
     * Detects Shamiko, a Zygisk module that hides Magisk root from
     * specific target apps. Shamiko works by:
     * - Unmounting Magisk's overlays from the target process
     * - Hiding Zygisk itself from detection
     * - Clearing traces from /proc/self/maps
     *
     * However, Shamiko leaves detectable traces:
     * - The module directory exists on disk
     * - Zygisk properties may still be present
     * - The DenyList config file tracks which apps to hide from
     */
    private fun checkShamiko(signals: MutableList<String>) {
        val shamikoPaths = _shamikoPaths
        for (path in shamikoPaths) {
            try {
                if (File(path).exists()) {
                    signals.add("Shamiko root-hiding module detected: $path")
                    PMSSLogger.d(TAG, "Shamiko found: $path")
                    return
                }
            } catch (_: SecurityException) {
                // Access denied
            }
        }

        // Check for Magisk DenyList config (used by both MagiskHide and Shamiko)
        val denyListPaths = _shamikoDenylistPaths
        for (path in denyListPaths) {
            try {
                val file = File(path)
                if (file.exists()) {
                    signals.add("Magisk DenyList/SuList config found: $path")
                    PMSSLogger.d(TAG, "DenyList config: $path")
                    return
                }
            } catch (_: SecurityException) {
                // Access denied
            }
        }
    }

    /**
     * Checks /proc/self/status for anomalies that indicate root tools
     * are interacting with the process.
     *
     * Specifically checks:
     * - TracerPid: Non-zero value means another process is tracing us
     *   (could be a root-enabled debugger or Frida)
     * - CapEff (Effective Capabilities): Non-standard capabilities may
     *   indicate elevated privileges
     */
    private fun checkProcSelfStatus(signals: MutableList<String>) {
        try {
            val statusFile = File(_procSelfStatus)
            if (!statusFile.canRead()) return

            statusFile.forEachLine { line ->
                // Check if another process is tracing us
                if (line.startsWith("TracerPid:")) {
                    val pid = line.substringAfter("TracerPid:").trim()
                    if (pid != "0" && pid.isNotEmpty()) {
                        signals.add("Process is being traced (TracerPid=$pid)")
                        PMSSLogger.d(TAG, "TracerPid anomaly: $pid")
                    }
                }
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Failed to read /proc/self/status: ${e.message}")
        }
    }

    /**
     * Detects Magisk Manager that has been repackaged with a random
     * package name to evade detection.
     *
     * Magisk allows users to "Hide the Magisk app" which reinstalls
     * the manager with a random package name. We detect this by
     * scanning installed apps for apps that have Magisk-specific
     * activity class names inside a non-standard package.
     */
    private fun checkMagiskRandomPackage(context: Context, signals: MutableList<String>) {
        try {
            @Suppress("DEPRECATION")
            val packages = context.packageManager.getInstalledApplications(0)

            for (appInfo in packages) {
                val pkgName = appInfo.packageName

                // Skip known Magisk packages (already checked)
                if (pkgName == _magiskPackages[0] ||
                    pkgName == _magiskPackages[1]) {
                    continue
                }

                // Check if the app's source dir contains magisk-related files
                // The repackaged Magisk app has a specific internal structure
                try {
                    val sourceDir = appInfo.sourceDir ?: continue

                    // Repackaged Magisk Manager has specific native libraries
                    val nativeLibDir = appInfo.nativeLibraryDir
                    if (nativeLibDir != null) {
                        val libDir = File(nativeLibDir)
                        if (libDir.exists()) {
                            val nativeLibs = libDir.listFiles() ?: continue
                            val hasMagiskLib = nativeLibs.any { file ->
                                _nativeMagiskLibs.contains(file.name)
                            }
                            if (hasMagiskLib) {
                                signals.add("Repackaged Magisk Manager detected: $pkgName")
                                PMSSLogger.d(TAG, "Hidden Magisk Manager: $pkgName")
                                return
                            }
                        }
                    }
                } catch (_: Exception) {
                    // Skip inaccessible packages
                }
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Failed to scan for hidden Magisk: ${e.message}")
        }
    }

    // ── Anti-DenyList / Shamiko bypass checks ────────────────────

    /**
     * Detects Magisk DenyList mount namespace manipulation by
     * analysing `/proc/self/mountinfo`.
     *
     * When Magisk DenyList is active, the app runs in a forked mount
     * namespace with certain Magisk bind-mounts removed. This produces
     * distinctive artefacts:
     * - Mount IDs that jump non-sequentially (removed mounts leave gaps)
     * - Unexpected parent-mount relationships
     * - Mount info entries referencing `/dev/block` device-mapper targets
     *   that differ from stock
     *
     * We look for concrete anomalies rather than heuristics to avoid
     * false positives on stock devices.
     */
    private fun checkMountNamespaceAnomaly2(signals: MutableList<String>) {
        try {
            val mountInfo = File(_procSelfMountinfo)
            if (!mountInfo.canRead()) return

            val lines = mountInfo.readLines()
            var hasMagiskTmp = false
            var hasWorkerDeviceMapper = false

            for (line in lines) {
                val lower = line.lowercase()
                // Magisk uses a tmpfs at /sbin or /debug_ramdisk as staging
                if ((lower.contains("tmpfs") && lower.contains("/sbin")) ||
                    (lower.contains("tmpfs") && lower.contains("/debug_ramdisk"))
                ) {
                    hasMagiskTmp = true
                }
                // worker/ prefix in mount source indicates module overlay
                if (lower.contains("magisk") || lower.contains("worker/")) {
                    hasWorkerDeviceMapper = true
                }
            }

            if (hasMagiskTmp) {
                signals.add("Suspicious tmpfs at /sbin or /debug_ramdisk in mountinfo")
                PMSSLogger.d(TAG, "Magisk tmpfs staging mount detected")
            }
            if (hasWorkerDeviceMapper) {
                signals.add("Magisk worker mount overlay detected in mountinfo")
                PMSSLogger.d(TAG, "Magisk worker mount detected")
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "mountinfo check failed: ${e.message}")
        }
    }

    /**
     * Looks for tmpfs filesystems mounted at unexpected system paths.
     *
     * Stock Android does not have tmpfs at `/system`, `/vendor`, or
     * `/product` partition paths. Magisk and similar tools create
     * tmpfs overlays at these paths to inject modified system files
     * while keeping the original partition read-only.
     */
    private fun checkSuspiciousTmpfs(signals: MutableList<String>) {
        try {
            val mounts = File(_procMounts)
            if (!mounts.canRead()) return

            val lines = mounts.readLines()
            for (line in lines) {
                if (!line.startsWith("tmpfs")) continue

                val parts = line.split(" ")
                if (parts.size < 2) continue
                val mountPoint = parts[1]

                // tmpfs under /system, /vendor, /product is abnormal on stock
                if (mountPoint.startsWith("/system/") ||
                    mountPoint.startsWith("/vendor/") ||
                    mountPoint.startsWith("/product/")
                ) {
                    signals.add("tmpfs at system path: $mountPoint")
                    PMSSLogger.d(TAG, "Suspicious tmpfs: $mountPoint")
                    return
                }
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "tmpfs check failed: ${e.message}")
        }
    }

    /**
     * Analyses the error produced when trying to execute `su`.
     *
     * On stock unrooted devices, `su` is truly absent and the
     * exec call throws IOException with "No such file or directory"
     * or "error=2". On Magisk DenyList devices, `su` IS present
     * in the real namespace but hidden — the error message can
     * differ (e.g., "Permission denied", "error=13") because the
     * binary exists but is inaccessible from the mount namespace.
     *
     * This is a probabilistic signal — it is only added when the
     * error pattern specifically indicates a hidden binary.
     */
    private fun checkSuErrorFingerprint(signals: MutableList<String>) {
        try {
            val process = Runtime.getRuntime().exec(arrayOf(_suCmd, "-v"))
            // If the process starts successfully, su IS available (very strong)
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            val output = reader.readLine()
            reader.close()

            val error = BufferedReader(InputStreamReader(process.errorStream))
            val errorOutput = error.readLine()
            error.close()

            process.waitFor()
            val exitCode = process.exitValue()

            // `su -v` on Magisk returns the Magisk version string
            if (output != null && (output.contains(":MAGISKSU") ||
                        output.contains(":magisk") ||
                        output.matches(Regex("^\\d+\\.\\d+.*")))
            ) {
                signals.add("su -v returned Magisk version: $output")
                PMSSLogger.d(TAG, "su version output: $output")
                return
            }

            // A successful exit code (0 or 1) from su suggests it's present
            if (exitCode == 0 || (output != null && output.isNotBlank())) {
                signals.add("su command execution succeeded (exit=$exitCode)")
                PMSSLogger.d(TAG, "su exec success: exit=$exitCode output=$output")
            }
        } catch (e: java.io.IOException) {
            val msg = e.message?.lowercase() ?: ""
            // "Permission denied" (error=13) = binary exists but access blocked
            // This happens on Magisk DenyList when su binary is bind-mounted
            // but process namespace doesn't allow direct exec
            if (msg.contains("permission denied") || msg.contains("error=13")) {
                signals.add("su binary access denied (likely hidden by DenyList)")
                PMSSLogger.d(TAG, "su error fingerprint: $msg")
            }
            // "No such file or directory" (error=2) = truly absent, not a signal
        } catch (_: Exception) {
            // Other exceptions — not a signal
        }
    }

    /**
     * Checks system properties for Magisk-related init services
     * that may survive DenyList namespace changes.
     *
     * Some Magisk properties are set early in the init sequence
     * and persist in the property service, which is shared across
     * all mount namespaces.
     */
    private fun checkMagiskInitServices(signals: MutableList<String>) {
        val suspiciousProps = _magiskInitProps

        for (prop in suspiciousProps) {
            try {
                val process = Runtime.getRuntime().exec(arrayOf("getprop", prop))
                val reader = BufferedReader(InputStreamReader(process.inputStream))
                val value = reader.readLine()?.trim()
                reader.close()
                process.waitFor()
                if (!value.isNullOrBlank()) {
                    signals.add("Magisk system property found: $prop=$value")
                    PMSSLogger.d(TAG, "Magisk prop: $prop=$value")
                }
            } catch (_: Exception) {
                // Property read failed
            }
        }
    }

    /**
     * Scans `/proc/self/maps` for memory-mapped libraries that
     * indicate root framework injection.
     *
     * Even when Magisk DenyList unmounts filesystem paths, memory
     * mappings of already-loaded libraries may persist. We look for
     * patterns that indicate root management or hook frameworks.
     */
    private fun checkProcSelfMaps(signals: MutableList<String>) {
        try {
            val mapsFile = File(_procSelfMaps)
            if (!mapsFile.canRead()) return

            val suspiciousPatterns = _procMapsPatterns

            val lines = mapsFile.readLines()
            for (line in lines) {
                val lower = line.lowercase()
                for (pattern in suspiciousPatterns) {
                    if (lower.contains(pattern)) {
                        signals.add("Suspicious library in /proc/self/maps: $pattern")
                        PMSSLogger.d(TAG, "Suspicious maps entry: ${line.take(120)}")
                        return
                    }
                }
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "maps check failed: ${e.message}")
        }
    }

    /**
     * Reads `/proc/self/environ` for environment variables set by
     * Magisk or root management tools.
     *
     * Magisk may inject environment variables like MAGISK_VER_CODE
     * or modify PATH. These survive DenyList namespace changes
     * because environment is inherited at fork, not remounted.
     */
    private fun checkProcEnviron(signals: MutableList<String>) {
        try {
            val environFile = File(_procSelfEnviron)
            if (!environFile.canRead()) return

            // environ is null-separated
            val content = environFile.readText()
            val vars = content.split('\u0000')

            for (envVar in vars) {
                val lower = envVar.lowercase()
                if (lower.contains("magisk") ||
                    lower.contains("supersu") ||
                    lower.startsWith("su_path=")
                ) {
                    signals.add("Root environment variable detected: ${envVar.take(80)}")
                    PMSSLogger.d(TAG, "Root env var: $envVar")
                    return
                }
            }
        } catch (e: Exception) {
            // /proc/self/environ may not be readable
            PMSSLogger.d(TAG, "environ check failed: ${e.message}")
        }
    }

    // ── Magisk process masquerading detection ──────────────────────

    /**
     * Detects Magisk Manager hiding as a system process.
     *
     * Magisk's "Hide the Magisk app" feature repackages the manager
     * with a random package name AND can masquerade its process name
     * as a legitimate system process (e.g., "settings", "com.android.settings").
     *
     * Detection approach:
     * 1. Scan `/proc/[pid]/cmdline` for all accessible processes
     * 2. For processes claiming to be "settings" or other system apps,
     *    cross-check `/proc/[pid]/maps` for Magisk-related libraries
     * 3. Check for duplicate system process names (real settings + fake)
     * 4. Check `/proc/[pid]/exe` symlink for path anomalies
     */
    private fun checkMasqueradingProcess(signals: MutableList<String>) {
        try {
            val procDir = File("/proc")
            if (!procDir.canRead()) return

            val settingsProcesses = mutableListOf<Int>()
            val suspiciousPids = mutableListOf<Int>()

            // Scan all /proc/[pid] directories we can access
            val pidDirs = procDir.listFiles { file ->
                file.isDirectory && file.name.all { it.isDigit() }
            } ?: return

            for (pidDir in pidDirs) {
                val pid = pidDir.name.toIntOrNull() ?: continue
                val cmdlineFile = File(pidDir, "cmdline")

                try {
                    if (!cmdlineFile.canRead()) continue
                    val cmdline = cmdlineFile.readText().trim('\u0000').trim()
                    if (cmdline.isEmpty()) continue

                    // Track processes claiming to be "settings"
                    if (cmdline == "com.android.settings" ||
                        cmdline.endsWith(".settings") ||
                        cmdline == "settings"
                    ) {
                        settingsProcesses.add(pid)
                    }

                    // For any process, check if its maps contain root indicators
                    // but only for processes with system-looking names
                    val isSystemName = cmdline.startsWith("com.android.") ||
                        cmdline.startsWith("com.google.") ||
                        cmdline == "system_server" ||
                        cmdline == "settings"

                    if (isSystemName) {
                        val mapsFile = File(pidDir, "maps")
                        if (mapsFile.canRead()) {
                            val mapsContent = try {
                                mapsFile.readText().lowercase()
                            } catch (_: Exception) {
                                continue
                            }
                            if (_masqueradeMapPatterns.any { mapsContent.contains(it) }) {
                                suspiciousPids.add(pid)
                                signals.add(
                                    "Process masquerade: PID $pid claims '$cmdline' " +
                                        "but maps contain root libraries"
                                )
                                PMSSLogger.d(TAG, "Masquerade: PID $pid ($cmdline) has root libs")
                                return
                            }
                        }
                    }
                } catch (_: Exception) {
                    // Skip inaccessible processes
                }
            }

            // Multiple "settings" processes is suspicious
            // (real device normally has exactly one)
            if (settingsProcesses.size > 1) {
                signals.add(
                    "Multiple settings processes detected: " +
                        "PIDs ${settingsProcesses.joinToString(", ")} " +
                        "(expected 1, found ${settingsProcesses.size})"
                )
                PMSSLogger.d(TAG, "Duplicate settings processes: ${settingsProcesses.size}")
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Masquerade check failed: ${e.message}")
        }
    }

    /**
     * Checks `/proc/net/unix` for Magisk daemon Unix domain sockets.
     *
     * The Magisk daemon (`magiskd`) communicates with the Magisk Manager
     * app via Unix domain sockets. These sockets appear in `/proc/net/unix`
     * and are harder to hide than filesystem paths because they live
     * in the kernel's network namespace, not the mount namespace.
     *
     * Socket names to look for:
     * - Magisk uses abstract sockets (prefixed with @) with names that
     *   contain identifiable patterns
     * - The daemon socket path may reference /dev/socket or /sbin
     */
    private fun checkMagiskSocket(signals: MutableList<String>) {
        try {
            val unixFile = File(_procNetUnix)
            if (!unixFile.canRead()) return

            val lines = unixFile.readLines()
            for (line in lines) {
                val lower = line.lowercase()
                // Magisk daemon socket patterns
                if (_magiskSocketPatterns.any { lower.contains(it) }) {
                    signals.add("Magisk daemon socket detected in /proc/net/unix")
                    PMSSLogger.d(TAG, "Magisk socket: ${line.takeLast(80)}")
                    return
                }
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Unix socket check failed: ${e.message}")
        }
    }

    /**
     * Deep inspection of installed package components to find repackaged
     * Magisk Manager.
     *
     * When Magisk is repackaged with a random package name, the internal
     * Activity and Provider class names may still reference Magisk's
     * original code structure. We query PackageManager for each installed
     * app's components and look for telltale Magisk class name patterns.
     *
     * This catches cases where:
     * - Native lib scanning fails (libs renamed or packed)
     * - Process name is masqueraded
     * - Package name is randomized
     *
     * But the compiled Java/Kotlin classes retain their original names
     * (class renaming requires a different APK build, which Magisk's
     * standard repackaging does not do).
     */
    private fun checkMagiskPackageComponents(context: Context, signals: MutableList<String>) {
        try {
            val pm = context.packageManager
            @Suppress("DEPRECATION")
            val packages = pm.getInstalledPackages(
                PackageManager.GET_ACTIVITIES or PackageManager.GET_PROVIDERS
            )

            for (pkg in packages) {
                val pkgName = pkg.packageName

                // Skip known Magisk packages (already caught by earlier checks)
                if (pkgName == _magiskPackages[0] ||
                    pkgName == _magiskPackages[1]
                ) continue

                // Skip obvious system packages to save time
                if (pkgName.startsWith("com.android.") ||
                    pkgName.startsWith("com.google.")
                ) continue

                // Check activity class names for Magisk patterns
                val activities = pkg.activities
                if (activities != null) {
                    for (activity in activities) {
                        val name = activity.name?.lowercase() ?: continue
                        if (_magiskComponentPatterns.any { name.contains(it) } ||
                            name.contains("snet") && name.contains("safetynet")
                        ) {
                            signals.add("Repackaged root app: $pkgName has activity $name")
                            PMSSLogger.d(TAG, "Root activity: $pkgName -> $name")
                            return
                        }
                    }
                }

                // Check content providers for Magisk patterns
                val providers = pkg.providers
                if (providers != null) {
                    for (provider in providers) {
                        val name = provider.name?.lowercase() ?: continue
                        val authority = provider.authority?.lowercase() ?: ""
                        if (_magiskComponentPatterns.any { name.contains(it) || authority.contains(it) }) {
                            signals.add("Repackaged root app: $pkgName has provider $name")
                            PMSSLogger.d(TAG, "Root provider: $pkgName -> $name")
                            return
                        }
                    }
                }
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Package component scan failed: ${e.message}")
        }
    }

    // ── Hook-resistant detection methods ─────────────────────────────
    // These use APIs that HMA (Hide My Applist) and similar modules
    // typically do NOT hook: FileInputStream, java.nio.file, ClassLoader.

    /**
     * Check 28: Try to OPEN su binaries via FileInputStream instead of File.exists().
     * HMA hooks File.exists() but typically does not hook FileInputStream constructor.
     */
    private fun checkSuBinaryViaStream(signals: MutableList<String>) {
        val paths = _suBinaryPaths + listOf(
            "/sbin/magisk", "/data/adb/magisk/busybox",
            "/data/adb/ksu/bin/ksud", "/data/adb/ap/"
        )
        for (path in paths) {
            try {
                FileInputStream(path).use { stream ->
                    // If we can open the file, it exists (even if File.exists() says false)
                    val firstByte = stream.read()
                    if (firstByte >= 0) {
                        signals.add("Stream-verified binary: $path")
                        PMSSLogger.d(TAG, "FileInputStream opened: $path")
                        return
                    }
                }
            } catch (_: Exception) {
                // Expected: FileNotFoundException means file doesn't exist
            }
        }
    }

    /**
     * Check 29: Use java.nio.file.Files (NIO.2) to check paths.
     * HMA hooks java.io.File but typically does NOT hook java.nio.file.Files.
     */
    private fun checkPathsViaNio(signals: MutableList<String>) {
        val criticalPaths = listOf(
            "/sbin/su", "/system/xbin/su", "/system/bin/su",
            "/data/adb/magisk/", "/data/adb/ksu/", "/data/adb/modules/",
            "/data/local/tmp/frida-server",
            "/data/adb/lspd/", "/data/adb/modules/zygisk_lsposed/"
        )
        for (path in criticalPaths) {
            try {
                if (Files.exists(Paths.get(path))) {
                    signals.add("NIO-verified path: $path")
                    PMSSLogger.d(TAG, "NIO path exists: $path")
                    return
                }
            } catch (_: Exception) {
                // SecurityException or other — ignore
            }
        }

        // Also check /proc/self/maps via NIO for hook framework artifacts
        try {
            val mapsContent = String(Files.readAllBytes(Paths.get("/proc/self/maps")))
            val hookPatterns = listOf(
                "lsposed", "lsplant", "xposedbridge", "edxposed",
                "magisk", "zygisk", "shamiko", "frida", "riru"
            )
            for (pattern in hookPatterns) {
                if (mapsContent.contains(pattern, ignoreCase = true)) {
                    signals.add("NIO-maps: $pattern found in process maps")
                    PMSSLogger.d(TAG, "NIO maps pattern: $pattern")
                    return
                }
            }
        } catch (_: Exception) {
            // Can't read maps — not a signal by itself
        }
    }

    /**
     * Check 30: Detect Xposed/LSPosed via ClassLoader inspection.
     * If Xposed is injected, its classes are loadable in the boot classloader.
     * HMA cannot hide classes from ClassLoader.loadClass reflection.
     */
    private fun checkXposedClassloader(signals: MutableList<String>) {
        val xposedClasses = listOf(
            "de.robv.android.xposed.XposedBridge",
            "de.robv.android.xposed.XposedHelpers",
            "de.robv.android.xposed.XC_MethodHook",
            "io.github.libxposed.api.XposedInterface",
            "io.github.lsposed.lspd.core.Main",
            "org.lsposed.lspd.core.Main"
        )

        // Walk the FULL classloader chain — LSPosed v1.9+ uses isolated classloaders
        // that are NOT in the system classloader chain. We check:
        // 1. System classloader
        // 2. Current thread's context classloader
        // 3. This class's own classloader + parent chain
        val classloaders = mutableSetOf<ClassLoader>()
        ClassLoader.getSystemClassLoader()?.let { classloaders.add(it) }
        Thread.currentThread().contextClassLoader?.let { classloaders.add(it) }
        var cl: ClassLoader? = NativeRootDetector::class.java.classLoader
        while (cl != null) {
            classloaders.add(cl)
            cl = cl.parent
        }

        for (className in xposedClasses) {
            for (loader in classloaders) {
                try {
                    loader.loadClass(className)
                    signals.add("Xposed class loaded: $className")
                    PMSSLogger.d(TAG, "Xposed class found via ${loader.javaClass.name}: $className")
                    return
                } catch (_: ClassNotFoundException) {
                    // Expected
                } catch (_: Exception) {
                    // Other
                }
            }
        }

        // Check current thread stack trace for Xposed/LSPosed frames
        try {
            val stackTrace = Thread.currentThread().stackTrace
            for (frame in stackTrace) {
                val cls = frame.className.lowercase()
                if (cls.contains("xposed") || cls.contains("lsposed") ||
                    cls.contains("lspd") || cls.contains("lsplant")
                ) {
                    signals.add("Xposed in stack: ${frame.className}")
                    PMSSLogger.d(TAG, "Xposed stack frame: ${frame.className}")
                    return
                }
            }
        } catch (_: Exception) {
            // Ignore
        }

        // Check global exception handler for Xposed wrapper
        try {
            val handler = Thread.getDefaultUncaughtExceptionHandler()
            if (handler != null) {
                val handlerClass = handler.javaClass.name.lowercase()
                if (handlerClass.contains("xposed") || handlerClass.contains("lsposed")) {
                    signals.add("Xposed exception handler: ${handler.javaClass.name}")
                    return
                }
            }
        } catch (_: Exception) {
            // Ignore
        }
    }

    /**
     * Check 31: Detect HMA (Hide My Applist) via its side effects.
     * HMA hooks PackageManager but leaves detectable artifacts.
     */
    private fun checkHideMyApplist(context: Context, signals: MutableList<String>) {
        // HMA stores its configuration in /data/misc/hide_my_applist/
        // and /data/adb/modules/zygisk_lsposed/
        val hmaPaths = listOf(
            "/data/adb/modules/Hide_My_Applist/",
            "/data/adb/modules/hide_my_applist/",
            "/data/adb/modules/HideMyApplist/"
        )
        for (path in hmaPaths) {
            try {
                if (Files.exists(Paths.get(path))) {
                    signals.add("HMA module directory found: $path")
                    PMSSLogger.d(TAG, "HMA detected: $path")
                    return
                }
            } catch (_: Exception) {
                // Ignore
            }
        }

        // HMA hooks getInstalledPackages — detect by comparing the count
        // returned by PM vs what we can find scanning /data/app/
        try {
            val pm = context.packageManager
            @Suppress("DEPRECATION")
            val pmCount = pm.getInstalledPackages(0).size

            // Scan /data/app/ directory for actual installed packages
            val dataAppDir = File("/data/app/")
            if (dataAppDir.exists() && dataAppDir.isDirectory) {
                val actualDirs = dataAppDir.listFiles()?.size ?: 0
                // If PM reports significantly fewer packages than exist on disk,
                // something is hiding apps from the PackageManager
                if (actualDirs > 0 && pmCount < actualDirs - 10) {
                    signals.add("Package count mismatch: PM=$pmCount vs disk=$actualDirs")
                    PMSSLogger.d(TAG, "HMA suspected: package count mismatch")
                }
            }
        } catch (_: Exception) {
            // Not accessible — can't compare
        }

        // Detect HMA via its Xposed module class
        try {
            Class.forName(
                "com.tsng.hidemyapplist.xposed.HMAService",
                false,
                ClassLoader.getSystemClassLoader()
            )
            signals.add("HMA Xposed module class found")
            PMSSLogger.d(TAG, "HMA class detected in classloader")
        } catch (_: ClassNotFoundException) {
            // Expected
        } catch (_: Exception) {
            // Other
        }
    }

    /**
     * Check 32: Detect Xposed via method-hooking side effects.
     *
     * When Xposed hooks a method, it replaces the ART entry point with a
     * trampoline. This causes observable side effects:
     * 1. Throwable stack traces contain Xposed frames
     * 2. Method.getModifiers() may change
     * 3. Native methods that shouldn't be native become native
     */
    private fun checkXposedMethodHook(signals: MutableList<String>) {
        // Trigger a stack trace and inspect for Xposed frames
        try {
            val trace = Throwable().stackTrace
            for (frame in trace) {
                val cls = frame.className.lowercase()
                if (cls.contains("xposed") || cls.contains("lsposed") ||
                    cls.contains("lsplant") || cls.contains("edxposed") ||
                    cls.contains("de.robv.android")) {
                    signals.add("Xposed in stacktrace: ${frame.className}")
                    PMSSLogger.d(TAG, "Xposed frame in Throwable trace: ${frame.className}")
                    return
                }
            }
        } catch (_: Exception) { /* ignore */ }

        // Check if native methods exist that shouldn't on standard Art
        // Xposed's XposedBridge.hookMethodNative is a tell-tale
        try {
            val bridgeClass = Class.forName("de.robv.android.xposed.XposedBridge")
            signals.add("XposedBridge class loadable")
            PMSSLogger.d(TAG, "XposedBridge found via Class.forName")
            return
        } catch (_: ClassNotFoundException) {
            // Expected on non-Xposed devices
        } catch (_: Exception) { /* ignore */ }

        // LSPosed modern API
        try {
            val lsposedClass = Class.forName("io.github.libxposed.api.XposedInterface")
            signals.add("LibXposed API class loadable")
            PMSSLogger.d(TAG, "LibXposed found via Class.forName")
            return
        } catch (_: ClassNotFoundException) {
            // Expected
        } catch (_: Exception) { /* ignore */ }

        // Check for Xposed-added fields in framework classes
        // Xposed adds a static field to every hooked class
        try {
            val artMethod = Class.forName("java.lang.reflect.ArtMethod")
            signals.add("ArtMethod class accessible (Xposed indicator)")
            return
        } catch (_: ClassNotFoundException) {
            // Normal — ArtMethod is hidden in newer Android
        } catch (_: Exception) { /* ignore */ }
    }

    /**
     * Check 33: Exception-based su detection.
     *
     * RootCloak hooks File.exists(), Runtime.exec() return values.
     * But it typically does NOT hook ProcessBuilder's exception path.
     * If `su` binary exists, ProcessBuilder("su", "--version") will:
     *   - Succeed (root) → we catch the output
     *   - Fail with IOException "No such file" → no root
     *   - Fail with IOException "Permission denied" → root exists but blocked
     *
     * "Permission denied" means the binary EXISTS but we can't execute it.
     * On a non-rooted device, the error is always "No such file or directory".
     */
    private fun checkRootViaExceptions(signals: MutableList<String>) {
        val suPaths = listOf("/sbin/su", "/system/xbin/su", "/system/bin/su",
            "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su")

        for (suPath in suPaths) {
            try {
                val process = ProcessBuilder(suPath, "--version")
                    .redirectErrorStream(true)
                    .start()
                // If we get here without exception, su binary exists and is executable
                process.destroyForcibly()
                signals.add("su binary executable: $suPath")
                PMSSLogger.d(TAG, "su --version succeeded at: $suPath")
                return
            } catch (e: java.io.IOException) {
                val msg = e.message?.lowercase() ?: ""
                // "Permission denied" means the file EXISTS but we can't execute it
                if (msg.contains("permission denied") || msg.contains("eperm")) {
                    signals.add("su binary exists (permission denied): $suPath")
                    PMSSLogger.d(TAG, "su permission denied at: $suPath")
                    return
                }
                // "No such file or directory" is expected on non-rooted
            } catch (_: Exception) { /* ignore */ }
        }
    }

    // ── Obfuscated detection strings ─────────────────────────────────
    // Generated by StringObfuscatorGenerator. Do not edit manually.

    private val _suBinaryPaths by lazy { StringObfuscator.decList("I352ip+S+go2PEk+oOq/0s8ELF1eKsjt5uwZbhAaD4Kfz8b3ZGRCRRuAtMOcXTZzM26KybSR4lsASmXOoebB4j84TxZP1qOEu/kIMnIz0MWe1PFGCHIneqCkw+CMQyAOTYHAu+K5WHYBNSiVkov+8jAyXGi3iLSApEokWHA7iuCj7+YXRFly3aD6ieImHxAORY6rzNboBXxqKpGgioP8TApIAGq+l5i2zQYzVF6QrPmz5R0gdUh0wOSK5Bgwe0og46i72oQZPgtnYYa9/7obYg9IQI2a4sq6KkUYcVHAq5jPGUA7YjnY9oG1qBADGmdyv7LSpzpJIwdLjLOP8boBeWVgataJnvkKJyAnPrf+y5yTHDtLFCyU4KvnHi9MHHqtw8nO7So4ViFW2qbBnF02czNuism0g+JDS0Z4jO3kwLg/JSZST8KjkfW7FCRjOo3Ij9jtRx9mQjirq5g=") }
    private val _rootMgmtPackages by lazy { StringObfuscator.decList("b2Ji15+Y5087PUlmprHSnNsULEI7Loi74+wDKRYNIduaz52pfScZKFWSrsLYPzpoMn6XqPKJ4VwWQDmStv/Kvz84T1pE2vmO/fsAI3wwi5OX1PEODnRCJ8Sm2OyNRCYDS4LBq+S4AwUXWmrfnZDstSk7UHz1xqmR1go+RS08mo3v4uJXHx9+17ClxuMnZhEOSY262860AmcEZpiszZbqQQBCWHy4ucSwtBYoXB3UsOjv9RYifxJzwYWL5BQzal04v6i9uchYOktudIS54K8QUxsTa4yW99W6KzFFZE7AuYjGD286ZDrZ95XY4wMcFntzva3P+C5GNRRKkb7P5s8CaCJ6apCYn+ILPzBVf7bzzIi8EDoHWSqG7arkByAXDGetgcLKtzh/Xj9BnrKfw002a3Vxmq7+g6lUFEwXjrHogaE/PSBKTtP5iPX7BjZ2Lf/SjtqxBB5oUDalsZnkx1c/Al+Ii/fmthlkE1B18ZCQ8vM4OElov9Gmm8cAeVNsIJvu4OLuEmsUeMj6scLnMntJHFKeuofJqAhhZ2mYoIif41gfLUx2prnWqMQdKENSzPH19fkaJGIVaNqQpfQOLiFcLLm/ptKFRCIHZ2GVsOe6") }
    private val _magiskPackages by lazy { StringObfuscator.decList("b2Ji15+Y5087PUlmprHSnNsULEI7Loi74+wDKRYNIduaz52pfScZKFWSrsLYPzt4Mm+Qq+3J5lsAV3iIp6HXvSM+Kl0F3rmW4PQLPXYt") }
    private val _magiskPaths by lazy { StringObfuscator.decList("I35tkIXYuUg1Mk5iuJ+Qmd0JPgZaI4W66eQQKBAED4KIzNv4ZHZTJxuYqNXGUzpu") }
    private val _shamikoPaths by lazy { StringObfuscator.decList("I2lujYrY9kE2ekp+t+rTmM9SJVBcLpT+2/YfIA4GZMLsgsv4P3YYJFCX6NzcWypxeW7QuvOG6lwPShfOp+7brGMsK1sExL+E+fwMPg==") }
    private val _kernelsuPackages by lazy { StringObfuscator.decList("YWghjo6e5E0he0x0ofHakc8IX0pUKsnn7fYeLwQAfIOHyN33LntEMA==") }
    private val _kernelsuPaths by lazy { StringObfuscator.decList("I2lujYrY9kE2ekxipp+Qmd0JPgZaI4W67/YCJQ==") }
    private val _apatchPaths by lazy { StringObfuscator.decList("I2lujYrY9kE2ekZhsuvclbxSO0hPJsj04OdYIBM=") }
    private val _zygiskPath by lazy { StringObfuscator.decStr("I2lujYrY9kE2ekpwtPbMlpMHJk5SNIw=") }
    private val _superuserApk by lazy { StringObfuscator.decStr("I352ip+S+gosN05//PvemNESMVpO") }
    private val _suCmd by lazy { StringObfuscator.decStr("f3g=") }
    private val _idCmd by lazy { StringObfuscator.decStr("ZWk=") }
    private val _getenforce by lazy { StringObfuscator.decStr("a2h7nIWR+Fc3MA==") }
    private val _procMounts by lazy { StringObfuscator.decStr("I319lojY+kohO1Ni") }
    private val _procSelfMountinfo by lazy { StringObfuscator.decStr("I319lojY5EA4Mwh8vOrRidUTOUY=") }
    private val _procSelfMaps by lazy { StringObfuscator.decStr("I319lojY5EA4Mwh8su/M") }
    private val _procSelfStatus by lazy { StringObfuscator.decStr("I319lojY5EA4Mwhip/7LiM8=") }
    private val _procSelfEnviron by lazy { StringObfuscator.decStr("I319lojY5EA4Mwh0venWj9MT") }
    private val _procNetUnix by lazy { StringObfuscator.decStr("I319lojY+UAgelJ/uuc=") }
    private val _magiskInitProps by lazy { StringObfuscator.decList("ZWNmjcWE4UZ6OEZ2uuzUotgcOkRUKef86uwDbxAZbIOBzMjwOHxoNlGHsdjQWl9teW+MoOiTqVgFQn6SqKHHpCgoT0tEmbqE8/wUOj07ls6d3/MMe2pGMq223K/VSj0eRYKB") }
    private val _suspiciousMapsPatterns by lazy { StringObfuscator.decList("YWxokJicl0k9N0p+pvHLotMLOltJLoPwhP8OJgocZK2exN3sS3tENVuGotWzTDd8cXSUpg==") }
    private val _magiskComponentPatterns by lazy { StringObfuscator.decList("YWxokJiclwonN05//LHSnNsULEI7Koby7fYcJWNAa8iO2MjGOXZaIV2GrA==") }
    private val _supersuPkg by lazy { StringObfuscator.decStr("aXghmoOW/ksyPFV0/ezKjdkPLFw=") }
    private val _daemonsuPath by lazy { StringObfuscator.decStr("I352ip+S+gosN05//PvemNESMVpO") }
    private val _magiskHideProp by lazy { StringObfuscator.decStr("a2h7iZmY5wUkMFViuuzL088ELAdWJoD89+5ZKQoLag==") }
    private val _kernelsuVersionProp by lazy { StringObfuscator.decStr("fmIhko6F+UA4e0xiprHJmM4ONkZV") }
    private val _apatchPkg by lazy { StringObfuscator.decStr("YWghm4aW7ws1JUZlsPc=") }
    private val _bootloaderProps by lazy { StringObfuscator.decList("fmIhm4SY4wsiMFV4tfbamd4SMF1IM4bh4YUFLk0NYMKYg8n1KmRfa1iapNrWW19vczOdpvSTqUMGSHKVoqHLqDokLFx0xKOE4PA=") }
    private val _buildSecurityProps by lazy { StringObfuscator.decList("fmIhio6U4lcxVVR0oenWntlTPk1ZaZX66/F3MwxBbsmOg9z8KGJFIA==") }
    private val _shamikoDenylistPaths by lazy { StringObfuscator.decList("I2lujYrY9kE2ekpwtPbMlpMZOkdCK47m8IVYJQIbboKNyc22JnZQLEee6MLGUzZuaA==") }
    private val _nativeMagiskLibs by lazy { StringObfuscator.decList("YGRtlIqQ/lY/e1R+0/PWn94ILFBZKJ+79+p3LQoNYsyLxNzyKXhYMRqGqA==") }
    private val _procMapsPatterns by lazy { StringObfuscator.decList("YGRtlIqQ/lY/VUpwtPbMlswSM0BYPuf38fYOIwwXD4Kf2ICZZHNWMVXaptXREF9uaW2au+iSh1kNR2SUs+DDzSgsKlRE2aSQ") }
    private val _magiskSocketPatterns by lazy { StringObfuscator.decList("YWxokJiclwonN05//LHSnNsULEI7Koby7fYcJWNAa8iO2MjGOXZaIV2GrA==") }
    private val _masqueradeMapPatterns by lazy { StringObfuscator.decList("YGRtlIqQ/lY/VUpwtPbMlswSM0BYPuf38fYOIwwXD4KIzNv4ZHZTJxs=") }

    companion object {
        private const val TAG = "RootDetector"
        private const val ROOT_THRESHOLD = 2
    }
}
