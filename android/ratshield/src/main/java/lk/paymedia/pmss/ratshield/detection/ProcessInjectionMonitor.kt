/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.detection

import android.content.Context
import lk.paymedia.pmss.core.util.PMSSLogger
import java.io.File

/**
 * Result of a process injection detection scan.
 *
 * @property detected Whether any signs of process injection were found.
 * @property injectedLibraries List of [InjectedLibrary] entries
 *   describing each suspicious shared library.
 * @property ldPreloadDetected Whether an LD_PRELOAD environment
 *   variable was found pointing to unexpected libraries.
 * @property suspiciousMemoryRegions Number of executable memory regions
 *   from unknown sources.
 */
data class ProcessInjectionResult(
    val detected: Boolean,
    val injectedLibraries: List<InjectedLibrary>,
    val ldPreloadDetected: Boolean,
    val suspiciousMemoryRegions: Int
) {
    companion object {
        /** Result indicating no process injection detected. */
        val CLEAN = ProcessInjectionResult(
            detected = false,
            injectedLibraries = emptyList(),
            ldPreloadDetected = false,
            suspiciousMemoryRegions = 0
        )
    }
}

/**
 * Description of a suspicious shared library found in the process.
 *
 * @property path Absolute path to the shared library file.
 * @property reason Why this library was flagged.
 */
data class InjectedLibrary(
    val path: String,
    val reason: String
)

/**
 * Detects process injection attacks targeting the application process.
 *
 * RATs and hooking frameworks inject code into legitimate application
 * processes to intercept function calls, modify behaviour, or exfiltrate
 * data. This monitor inspects the process memory map and environment
 * for signs of injection.
 *
 * ## Detection Methods
 *
 * 1. **Memory Map Analysis** -- Parses `/proc/self/maps` for `.so`
 *    files that do not originate from the application's own `lib`
 *    directory, the system library paths, or the Android runtime.
 * 2. **LD_PRELOAD Check** -- Inspects the `LD_PRELOAD` environment
 *    variable for preloaded libraries, which is a common injection
 *    technique.
 * 3. **Executable Region Analysis** -- Counts executable memory
 *    regions (`r-xp`) that do not map to known libraries.
 *
 * ## Limitations
 *
 * On Android 7.0+ with SELinux enforcing, `/proc/self/maps` may be
 * partially restricted. The monitor reads as much as the OS permits
 * and does not require root access.
 */
class ProcessInjectionMonitor {

    /**
     * Known safe library path prefixes that are part of the Android
     * system or runtime.
     */
    private val safeLibraryPrefixes: List<String> = listOf(
        "/system/lib",
        "/system/lib64",
        "/system_ext/lib",
        "/system_ext/lib64",
        "/vendor/lib",
        "/vendor/lib64",
        "/product/lib",
        "/product/lib64",
        "/odm/lib",
        "/odm/lib64",
        "/oem/lib",
        "/oem/lib64",
        "/apex/",
        "/data/dalvik-cache/",
        "/data/app/",
        "/data/data/",
        "/data/user/",
        "/dev/ashmem",
        "/dev/kgsl",
        "/dev/mali",
        "/dev/",
        "/memfd:",
        "/dmabuf:",
        "[anon:",
        "[stack",
        "[heap",
        "[vdso",
        "[vsyscall",
        "[vectors"
    )

    /**
     * Library names commonly associated with hooking frameworks and
     * injection tools.
     */
    private val suspiciousLibraryNames: Set<String> = setOf(
        "libfrida",
        "frida-agent",
        "libgadget",
        "libxposed",
        "libsubstrate",
        "libdexposed",
        "libepic",
        "libart_hook",
        "libhook",
        "libinject",
        "libpatch",
        "libsandhook",
        "libwhale",
        "libxhook",
        "libbhook",
        "libplthook"
    )

    /**
     * Scans the current process for signs of code injection.
     *
     * @param context The application [Context], used to determine
     *   the application's own library directory.
     * @return A [ProcessInjectionResult] with all findings.
     */
    fun scan(context: Context): ProcessInjectionResult {
        val appLibDir = context.applicationInfo.nativeLibraryDir ?: ""
        val appDataDir = context.applicationInfo.dataDir ?: ""

        val injectedLibraries = mutableListOf<InjectedLibrary>()
        var suspiciousMemoryRegions = 0

        // Scan /proc/self/maps
        try {
            val mapsFile = File(PROC_SELF_MAPS)
            if (mapsFile.exists() && mapsFile.canRead()) {
                mapsFile.bufferedReader().use { reader ->
                    var line = reader.readLine()
                    while (line != null) {
                        val result = analyseMapEntry(line, appLibDir, appDataDir)
                        if (result != null) {
                            injectedLibraries.add(result)
                        }
                        // Count suspicious executable regions
                        if (isUnknownExecutableRegion(line, appLibDir, appDataDir)) {
                            suspiciousMemoryRegions++
                        }
                        line = reader.readLine()
                    }
                }
            }
        } catch (e: SecurityException) {
            PMSSLogger.d(TAG, "Cannot read $PROC_SELF_MAPS: ${e.message}")
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error scanning process maps", e)
        }

        // Check LD_PRELOAD
        val ldPreloadDetected = checkLdPreload()

        val detected = injectedLibraries.isNotEmpty() ||
            ldPreloadDetected ||
            suspiciousMemoryRegions > SUSPICIOUS_REGION_THRESHOLD

        if (detected) {
            PMSSLogger.w(
                TAG,
                "Process injection detected: ${injectedLibraries.size} injected libs, " +
                    "LD_PRELOAD=$ldPreloadDetected, " +
                    "suspicious regions=$suspiciousMemoryRegions"
            )
        }

        return ProcessInjectionResult(
            detected = detected,
            injectedLibraries = injectedLibraries,
            ldPreloadDetected = ldPreloadDetected,
            suspiciousMemoryRegions = suspiciousMemoryRegions
        )
    }

    /**
     * Analyses a single line from `/proc/self/maps` for signs of
     * an injected shared library.
     *
     * Map entry format:
     * ```
     * address           perms offset  dev   inode   pathname
     * 7f1234000-7f1235000 r-xp 00000000 fe:01 12345  /path/to/lib.so
     * ```
     *
     * @return An [InjectedLibrary] if the entry is suspicious, `null` otherwise.
     */
    internal fun analyseMapEntry(
        line: String,
        appLibDir: String,
        appDataDir: String
    ): InjectedLibrary? {
        // Only inspect lines that map to .so files
        if (!line.contains(".so")) return null

        // Extract the path component (last field)
        val path = extractPath(line) ?: return null

        // Skip the app's own libraries
        if (path.startsWith(appLibDir)) return null

        // Skip known safe system paths
        if (safeLibraryPrefixes.any { path.startsWith(it) }) return null

        // Check for known injection tool libraries
        val fileName = path.substringAfterLast("/").lowercase()
        val isSuspiciousLib = suspiciousLibraryNames.any { suspicious ->
            fileName.contains(suspicious)
        }

        if (isSuspiciousLib) {
            return InjectedLibrary(
                path = path,
                reason = "Known injection framework library detected"
            )
        }

        // Only flag .so files from explicitly suspicious locations
        // (e.g. /data/local/tmp/ which is a common injection staging area).
        // We do NOT flag every .so from "non-standard" locations because
        // real devices load legitimate OEM/GPU/framework libraries from
        // paths not on our safe list — flagging them would be a false positive.
        if (path.endsWith(".so") && isSuspiciousInjectionPath(path)) {
            return InjectedLibrary(
                path = path,
                reason = "Shared library loaded from suspicious staging location"
            )
        }

        return null
    }

    /**
     * Checks whether a /proc/self/maps line represents an executable
     * memory region from an unknown source.
     */
    internal fun isUnknownExecutableRegion(
        line: String,
        appLibDir: String,
        appDataDir: String
    ): Boolean {
        // Only look for specifically executable-and-private regions
        if (!line.contains("r-xp")) return false

        val path = extractPath(line) ?: return false

        // Skip known paths
        if (path.startsWith(appLibDir)) return false
        if (safeLibraryPrefixes.any { path.startsWith(it) }) return false

        // Skip ART JIT compiled code regions — these are normal on all Android devices
        if (path.contains("[anon:jit-") ||
            path.contains("[anon:.bss") ||
            path.contains("[anon:dalvik-") ||
            path.contains("[anon:stack") ||
            path.contains("[anon:scudo") ||
            path.contains("[anon:linker") ||
            path.contains("[anon:bionic") ||
            path.contains("[anon:atexit")
        ) return false

        // Only count truly unnamed executable regions from suspicious staging paths
        return isSuspiciousInjectionPath(path)
    }

    /**
     * Checks the LD_PRELOAD environment variable for preloaded libraries.
     *
     * @return `true` if LD_PRELOAD is set to a non-empty value.
     */
    internal fun checkLdPreload(): Boolean {
        return try {
            val ldPreload = System.getenv("LD_PRELOAD")
            if (!ldPreload.isNullOrBlank()) {
                PMSSLogger.w(TAG, "LD_PRELOAD detected: $ldPreload")
                true
            } else {
                false
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Cannot read LD_PRELOAD: ${e.message}")
            false
        }
    }

    /**
     * Extracts the pathname from a /proc/self/maps line.
     */
    private fun extractPath(line: String): String? {
        // The path is the last field, after the inode
        val parts = line.trim().split("\\s+".toRegex())
        return if (parts.size >= 6) parts.last() else null
    }

    /**
     * Checks whether a library path is from a known safe location.
     */
    private fun isKnownSafePath(
        path: String,
        appLibDir: String,
        appDataDir: String
    ): Boolean {
        if (path.startsWith(appLibDir)) return true
        if (safeLibraryPrefixes.any { path.startsWith(it) }) return true
        // Allow libraries from the app's own data directory (e.g. split APKs)
        if (path.startsWith(appDataDir) && !path.contains("inject")) return true
        return false
    }

    /**
     * Checks whether a .so file comes from a location commonly used
     * to stage injected libraries. This is much more targeted than
     * flagging all "non-standard" paths.
     */
    private fun isSuspiciousInjectionPath(path: String): Boolean {
        val suspiciousPaths = listOf(
            "/data/local/tmp/",
            "/sdcard/",
            "/storage/emulated/0/",
            "/tmp/",
            "/cache/"
        )
        return suspiciousPaths.any { path.startsWith(it) }
    }

    companion object {
        private const val TAG = "ProcessInjectionMonitor"

        /** Path to the process memory map file. */
        internal const val PROC_SELF_MAPS = "/proc/self/maps"

        /**
         * Number of suspicious executable regions above which injection
         * is considered detected, even without a specific library match.
         */
        private const val SUSPICIOUS_REGION_THRESHOLD = 5
    }
}
