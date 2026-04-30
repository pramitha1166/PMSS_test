/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield.detection

import lk.paymedia.pmss.core.PMSSModuleType
import lk.paymedia.pmss.core.security.NativeCrossCheck
import lk.paymedia.pmss.core.util.PMSSLogger
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Multi-signal detector for the Frida dynamic instrumentation framework.
 *
 * Frida is a widely used reverse-engineering toolkit that allows
 * runtime hooking of methods, memory inspection, and script injection.
 * This detector employs multiple independent signals to identify
 * Frida's presence with high confidence.
 *
 * ## Detection Signals
 *
 * 1. **Port scanning** -- Frida server listens on TCP port 27042 by default.
 * 2. **Process maps** -- Frida agents (`frida-agent`, `frida-gadget`,
 *    `frida-server`) appear as shared libraries in `/proc/self/maps`.
 * 3. **Native library scan** -- Runtime enumeration of loaded native
 *    libraries for Frida-related artifacts.
 * 4. **Process enumeration** -- Scanning `/proc` for `frida-server`
 *    process entries.
 * 5. **r2frida detection** -- Checks for the radare2 + Frida bridge.
 * 6. **objection detection** -- Checks for the objection mobile
 *    exploration framework built on Frida.
 *
 * ## Thread Safety
 *
 * All methods are safe to call from any thread. No internal mutable
 * state is held between invocations.
 */
object FridaDetector {

    private const val TAG = "FridaDetector"

    /** Frida server's default listening port. */
    private const val FRIDA_DEFAULT_PORT = 27042

    /** Socket connection timeout for port scan (milliseconds). */
    private const val PORT_SCAN_TIMEOUT_MS = 200

    /** Known Frida artifact strings to search for in `/proc/self/maps`. */
    private val FRIDA_MAP_INDICATORS = listOf(
        "frida-agent",
        "frida-gadget",
        "frida-server",
        "frida-helper",
        "frida-inject"
    )

    /** Filesystem paths where Frida binaries are commonly deployed. */
    private val FRIDA_FILE_PATHS = listOf(
        "/data/local/tmp/frida-server",
        "/data/local/tmp/re.frida.server",
        "/data/local/tmp/frida-agent",
        "/data/local/tmp/frida-gadget",
        "/sdcard/frida-server",
        "/data/local/tmp/frida-inject"
    )

    /** r2frida artifact indicators. */
    private val R2FRIDA_INDICATORS = listOf(
        "r2frida",
        "libr2frida"
    )

    /** objection framework artifact indicators. */
    private val OBJECTION_INDICATORS = listOf(
        "objection",
        "frida-gadget-config"
    )

    /**
     * Runs all Frida detection signals and returns a consolidated result.
     *
     * Each signal is executed independently; failure in one signal does
     * not prevent the others from running. The overall [FridaDetectionResult.detected]
     * flag is `true` if any signal fires.
     *
     * @return [FridaDetectionResult] with per-signal breakdown.
     */
    fun detect(): FridaDetectionResult {
        val signals = mutableListOf<String>()

        val portOpen = checkFridaPort(signals)
        val librariesLoaded = checkProcessMaps(signals)
        val nativeLibs = checkNativeLibraries(signals)
        val serverProcess = checkFridaServerProcess(signals)
        val r2frida = checkR2Frida(signals)
        val objection = checkObjection(signals)

        val javaDetected = portOpen || librariesLoaded || nativeLibs ||
            serverProcess || r2frida || objection

        // F7 cross-check: run the native Frida detector inside
        // libpmss_core.so, compare results, emit CONFIG_TAMPERING on
        // disagreement. If the .so is missing / unlinked the verdict
        // is reported as unavailable and we fall back to the Java
        // result unchanged.
        val verdict = NativeCrossCheck.crossCheckFrida(javaDetected)
        if (verdict.tamperSuspected) {
            NativeCrossCheck.reportTamper("frida", verdict, PMSSModuleType.APPSHIELD)
            signals.add(
                "F7 cross-check disagreement: java=${verdict.javaResult}, " +
                    "native=${verdict.nativeResult}, hmacValid=${verdict.hmacValid}"
            )
        }
        val detected = verdict.trustedResult

        if (detected) {
            PMSSLogger.w(TAG, "Frida detected with ${signals.size} signal(s)")
        }

        return FridaDetectionResult(
            detected = detected,
            signals = signals.toList(),
            fridaPortOpen = portOpen,
            fridaLibrariesLoaded = librariesLoaded || nativeLibs,
            fridaServerProcess = serverProcess,
            r2fridaDetected = r2frida,
            objectionDetected = objection,
            nativeCrossCheckTampered = verdict.tamperSuspected
        )
    }

    /**
     * Attempts a TCP connection to Frida's default port on localhost.
     *
     * A successful connection strongly indicates that `frida-server`
     * is running on the device.
     *
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if the port accepted a connection.
     */
    private fun checkFridaPort(signals: MutableList<String>): Boolean {
        return try {
            Socket().use { socket ->
                socket.connect(
                    InetSocketAddress("127.0.0.1", FRIDA_DEFAULT_PORT),
                    PORT_SCAN_TIMEOUT_MS
                )
                signals.add("Frida default port $FRIDA_DEFAULT_PORT is open on localhost")
                true
            }
        } catch (e: Exception) {
            // Port is not open -- expected on clean devices
            false
        }
    }

    /**
     * Scans `/proc/self/maps` for memory-mapped Frida shared libraries.
     *
     * When Frida injects into a process, its agent libraries appear in
     * the process's memory map. This check reads the maps file line by
     * line and searches for known Frida library names.
     *
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if any Frida library was found in the memory map.
     */
    private fun checkProcessMaps(signals: MutableList<String>): Boolean {
        return try {
            val mapsFile = File("/proc/self/maps")
            if (!mapsFile.exists()) return false

            var found = false
            BufferedReader(InputStreamReader(mapsFile.inputStream())).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    val lowerLine = line.lowercase()
                    for (indicator in FRIDA_MAP_INDICATORS) {
                        if (lowerLine.contains(indicator)) {
                            signals.add("Frida library '$indicator' found in /proc/self/maps")
                            found = true
                            // Continue scanning to gather all signals
                        }
                    }
                    line = reader.readLine()
                }
            }
            found
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Failed to read /proc/self/maps: ${e.message}")
            false
        }
    }

    /**
     * Enumerates loaded native libraries via `Runtime` and checks for
     * Frida-related artifacts in the library paths.
     *
     * This complements the `/proc/self/maps` check by inspecting the
     * runtime's internal library list.
     *
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if any Frida native library was found.
     */
    private fun checkNativeLibraries(signals: MutableList<String>): Boolean {
        return try {
            // Access the classLoader's native library directories
            val classLoader = FridaDetector::class.java.classLoader ?: return false
            val pathListField = classLoader.javaClass.superclass
                ?.getDeclaredField("pathList")
            pathListField?.isAccessible = true
            val pathList = pathListField?.get(classLoader) ?: return false

            val nativeLibDirsField = pathList.javaClass
                .getDeclaredField("nativeLibraryDirectories")
            nativeLibDirsField.isAccessible = true

            @Suppress("UNCHECKED_CAST")
            val nativeLibDirs = nativeLibDirsField.get(pathList) as? List<File> ?: return false

            var found = false
            for (dir in nativeLibDirs) {
                if (!dir.isDirectory) continue
                val files = dir.listFiles() ?: continue
                for (file in files) {
                    val name = file.name.lowercase()
                    // Check for Frida-specific patterns. "gadget" alone is
                    // too broad and could match legitimate libraries; we
                    // specifically check for "frida-gadget" or "frida_gadget".
                    if (name.contains("frida") ||
                        name.contains("frida-gadget") ||
                        name.contains("frida_gadget")
                    ) {
                        signals.add("Frida native library found: ${file.absolutePath}")
                        found = true
                    }
                }
            }
            found
        } catch (e: Exception) {
            // Reflection may fail on some Android versions/ROMs -- that is acceptable
            PMSSLogger.d(TAG, "Native library enumeration failed: ${e.message}")
            false
        }
    }

    /**
     * Scans `/proc` for processes matching `frida-server`.
     *
     * On rooted devices or those with Frida deployed via Magisk modules,
     * `frida-server` runs as a separate process visible in `/proc`.
     *
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if a `frida-server` process was found.
     */
    private fun checkFridaServerProcess(signals: MutableList<String>): Boolean {
        return try {
            val procDir = File("/proc")
            if (!procDir.isDirectory) return false

            val pidDirs = procDir.listFiles { file ->
                file.isDirectory && file.name.all { it.isDigit() }
            } ?: return false

            for (pidDir in pidDirs) {
                val cmdlineFile = File(pidDir, "cmdline")
                if (!cmdlineFile.exists() || !cmdlineFile.canRead()) continue

                try {
                    val cmdline = cmdlineFile.readText().replace('\u0000', ' ').trim()
                    if (cmdline.contains("frida-server", ignoreCase = true) ||
                        cmdline.contains("frida-helper", ignoreCase = true)
                    ) {
                        signals.add("Frida server process detected: PID=${pidDir.name}")
                        return true
                    }
                } catch (e: Exception) {
                    // Permission denied for some PIDs is normal
                    continue
                }
            }
            false
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Process scan failed: ${e.message}")
            false
        }
    }

    /**
     * Checks for r2frida (radare2 + Frida bridge) artifacts.
     *
     * r2frida enables radare2 analysis through Frida, providing a
     * powerful combined reverse-engineering environment.
     *
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if r2frida artifacts were found.
     */
    private fun checkR2Frida(signals: MutableList<String>): Boolean {
        return try {
            val mapsFile = File("/proc/self/maps")
            if (!mapsFile.exists()) return false

            var found = false
            BufferedReader(InputStreamReader(mapsFile.inputStream())).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    val lowerLine = line.lowercase()
                    for (indicator in R2FRIDA_INDICATORS) {
                        if (lowerLine.contains(indicator)) {
                            signals.add("r2frida artifact detected: '$indicator'")
                            found = true
                        }
                    }
                    line = reader.readLine()
                }
            }
            found
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Checks for the objection mobile exploration framework.
     *
     * Objection is built on top of Frida and automates many common
     * instrumentation tasks for mobile application testing.
     *
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if objection artifacts were found.
     */
    private fun checkObjection(signals: MutableList<String>): Boolean {
        return try {
            // Check process maps for objection artifacts
            val mapsFile = File("/proc/self/maps")
            if (!mapsFile.exists()) return false

            var found = false
            BufferedReader(InputStreamReader(mapsFile.inputStream())).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    val lowerLine = line.lowercase()
                    for (indicator in OBJECTION_INDICATORS) {
                        if (lowerLine.contains(indicator)) {
                            signals.add("Objection framework artifact detected: '$indicator'")
                            found = true
                        }
                    }
                    line = reader.readLine()
                }
            }

            // Also check for objection config files
            val objectionPaths = listOf(
                "/data/local/tmp/.objection",
                "/data/local/tmp/frida-gadget-config.so"
            )
            for (path in objectionPaths) {
                if (File(path).exists()) {
                    signals.add("Objection config file found: $path")
                    found = true
                }
            }

            found
        } catch (e: Exception) {
            false
        }
    }
}
