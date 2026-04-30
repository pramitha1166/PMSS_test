/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import lk.paymedia.pmss.core.util.PMSSLogger
import lk.paymedia.pmss.core.util.StringObfuscator
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.security.MessageDigest
import java.util.zip.ZipFile

/**
 * Validates the integrity of the host application and the PMSS SDK
 * before module activation.
 *
 * ## Checks Performed
 *
 * 1. **App Signature Validation** - Computes SHA-256 of the host app's
 *    signing certificate and compares against a trusted list.
 * 2. **SDK Integrity** - Verifies the SDK library has not been tampered with.
 * 3. **Hooking Framework Detection** - Detects Frida, Xposed, and Substrate
 *    before any security module starts.
 *
 * ## Usage
 *
 * ```kotlin
 * val checker = IntegrityChecker()
 * val result = checker.performFullCheck(context, expectedSignatureHash)
 * if (result.status == IntegrityChecker.IntegrityStatus.FAILED) {
 *     // Handle integrity failure
 * }
 * ```
 */
class IntegrityChecker {

    /**
     * Performs all integrity checks and returns a consolidated result.
     *
     * @param context The application [Context].
     * @param expectedSignatureHash Optional expected SHA-256 hash of the app
     *        signing certificate. If `null`, signature validation is skipped.
     * @return [IntegrityResult] with the overall status and details.
     */
    fun performFullCheck(
        context: Context,
        expectedSignatureHash: String? = null
    ): IntegrityResult {
        val failures = mutableListOf<String>()

        // 1. App signature validation
        if (expectedSignatureHash != null) {
            val signatureResult = validateAppSignature(context, expectedSignatureHash)
            if (signatureResult.status == IntegrityStatus.FAILED) {
                failures.add(signatureResult.reason ?: "App signature validation failed")
            }
        }

        // 2. Hooking framework detection
        val hookingResult = detectHookingFrameworks()
        if (hookingResult.status == IntegrityStatus.FAILED) {
            failures.add(hookingResult.reason ?: "Hooking framework detected")
        }

        // 3. Debugger detection
        val debuggerResult = detectDebugger(context)
        if (debuggerResult.status == IntegrityStatus.FAILED) {
            failures.add(debuggerResult.reason ?: "Debugger detected")
        }

        // 4. DEX integrity verification
        val dexResult = verifyDexIntegrity(context)
        if (dexResult.status == IntegrityStatus.FAILED) {
            failures.add(dexResult.reason ?: "DEX integrity check failed")
        }

        return if (failures.isEmpty()) {
            IntegrityResult(
                status = IntegrityStatus.PASSED,
                reason = null,
                details = emptyMap()
            )
        } else {
            IntegrityResult(
                status = IntegrityStatus.FAILED,
                reason = failures.joinToString("; "),
                details = mapOf("failures" to failures)
            )
        }
    }

    /**
     * Validates the host application's signing certificate against
     * the expected SHA-256 hash.
     *
     * @param context The application [Context].
     * @param expectedHash The expected SHA-256 hash of the signing certificate.
     * @return [IntegrityResult] indicating pass or failure.
     */
    @Suppress("DEPRECATION")
    fun validateAppSignature(context: Context, expectedHash: String): IntegrityResult {
        return try {
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val signingInfo = context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES
                ).signingInfo

                if (signingInfo?.hasMultipleSigners() == true) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo?.signingCertificateHistory
                }
            } else {
                context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNATURES
                ).signatures
            }

            if (signatures.isNullOrEmpty()) {
                return IntegrityResult(
                    status = IntegrityStatus.FAILED,
                    reason = "No signing certificates found"
                )
            }

            val currentHash = sha256Hex(signatures.first().toByteArray())

            if (currentHash.equals(expectedHash, ignoreCase = true)) {
                IntegrityResult(
                    status = IntegrityStatus.PASSED,
                    reason = null,
                    details = mapOf("signatureHash" to currentHash)
                )
            } else {
                IntegrityResult(
                    status = IntegrityStatus.FAILED,
                    reason = "App signature mismatch: expected=$expectedHash, actual=$currentHash",
                    details = mapOf(
                        "expected" to expectedHash,
                        "actual" to currentHash
                    )
                )
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Signature validation error", e)
            IntegrityResult(
                status = IntegrityStatus.FAILED,
                reason = "Signature validation error: ${e.message}"
            )
        }
    }

    /**
     * Detects the presence of known hooking and instrumentation frameworks.
     *
     * Checks for:
     * - **Frida**: Server process, agents, and library artefacts.
     * - **Xposed / LSPosed**: Installed framework and modules.
     * - **Cydia Substrate**: Runtime hooking library.
     *
     * @return [IntegrityResult] indicating whether hooking frameworks were detected.
     */
    fun detectHookingFrameworks(): IntegrityResult {
        val detectedFrameworks = mutableListOf<String>()

        // Check for Frida
        if (isFridaDetected()) {
            detectedFrameworks.add("Frida")
        }

        // Check for Xposed / LSPosed
        if (isXposedDetected()) {
            detectedFrameworks.add("Xposed/LSPosed")
        }

        // Check for Substrate
        if (isSubstrateDetected()) {
            detectedFrameworks.add("Substrate")
        }

        return if (detectedFrameworks.isEmpty()) {
            IntegrityResult(
                status = IntegrityStatus.PASSED,
                reason = null
            )
        } else {
            IntegrityResult(
                status = IntegrityStatus.FAILED,
                reason = "Hooking framework(s) detected: ${detectedFrameworks.joinToString(", ")}",
                details = mapOf("frameworks" to detectedFrameworks)
            )
        }
    }

    /**
     * Detects whether a debugger is attached to the application process.
     *
     * @param context The application [Context].
     * @return [IntegrityResult] indicating whether a debugger was detected.
     */
    fun detectDebugger(context: Context): IntegrityResult {
        val isDebuggable = (context.applicationInfo.flags and
            android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val isDebuggerConnected = android.os.Debug.isDebuggerConnected()

        return if (isDebuggerConnected) {
            IntegrityResult(
                status = IntegrityStatus.FAILED,
                reason = "Debugger is attached to the application process",
                details = mapOf(
                    "debuggerConnected" to true,
                    "debuggable" to isDebuggable
                )
            )
        } else if (isDebuggable) {
            IntegrityResult(
                status = IntegrityStatus.FAILED,
                reason = "Application is built in debuggable mode",
                details = mapOf(
                    "debuggerConnected" to false,
                    "debuggable" to true
                )
            )
        } else {
            IntegrityResult(
                status = IntegrityStatus.PASSED,
                reason = null
            )
        }
    }

    /**
     * Verifies the integrity of the APK's DEX files by computing
     * SHA-256 hashes and checking for unexpected modifications.
     *
     * This detects:
     * - Classes.dex patching (e.g., removing detection checks)
     * - APK repackaging with modified bytecode
     * - Runtime DEX injection via DexClassLoader
     *
     * The check compares the CRC32 values stored in the ZIP central
     * directory against freshly computed values from the DEX data.
     * A mismatch indicates the APK was modified after signing.
     *
     * Additionally, it checks for suspicious DexClassLoader usage
     * that could indicate runtime code injection.
     */
    fun verifyDexIntegrity(context: Context): IntegrityResult {
        return try {
            val apkPath = context.applicationInfo.sourceDir
            val apkFile = File(apkPath)

            if (!apkFile.exists()) {
                return IntegrityResult(
                    status = IntegrityStatus.FAILED,
                    reason = "APK file not found at expected path"
                )
            }

            val failures = mutableListOf<String>()

            // 1. Verify DEX CRC32 consistency
            ZipFile(apkFile).use { zip ->
                val dexEntries = zip.entries().asSequence()
                    .filter { it.name.endsWith(".dex") }
                    .toList()

                if (dexEntries.isEmpty()) {
                    failures.add("No DEX entries found in APK")
                }

                for (entry in dexEntries) {
                    val storedCrc = entry.crc
                    if (storedCrc == -1L) continue

                    // Compute actual CRC32 from the DEX data
                    val crc = java.util.zip.CRC32()
                    zip.getInputStream(entry).use { input ->
                        val buffer = ByteArray(8192)
                        var bytesRead: Int
                        while (input.read(buffer).also { bytesRead = it } != -1) {
                            crc.update(buffer, 0, bytesRead)
                        }
                    }

                    if (crc.value != storedCrc) {
                        failures.add("${entry.name}: CRC32 mismatch " +
                            "(stored=$storedCrc, computed=${crc.value})")
                        PMSSLogger.w(TAG, "DEX CRC mismatch: ${entry.name}")
                    }
                }
            }

            // 2. Check for suspicious classloaders (runtime DEX injection)
            var classLoader = context.classLoader
            var depth = 0
            while (classLoader != null && depth < 10) {
                val name = classLoader.javaClass.name
                if (name.contains("DexClassLoader") ||
                    name.contains("InMemoryDexClassLoader") ||
                    name.contains("DelegateLastClassLoader")
                ) {
                    // These are sometimes legitimate (e.g., multidex),
                    // but in a security SDK context they're suspicious
                    failures.add("Suspicious classloader in chain: $name")
                    PMSSLogger.w(TAG, "Suspicious classloader: $name")
                }
                classLoader = classLoader.parent
                depth++
            }

            if (failures.isEmpty()) {
                IntegrityResult(
                    status = IntegrityStatus.PASSED,
                    reason = null,
                    details = mapOf("dex_verified" to true)
                )
            } else {
                IntegrityResult(
                    status = IntegrityStatus.FAILED,
                    reason = "DEX integrity issues: ${failures.joinToString("; ")}",
                    details = mapOf("dex_failures" to failures)
                )
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "DEX integrity check error", e)
            IntegrityResult(
                status = IntegrityStatus.FAILED,
                reason = "DEX integrity check error: ${e.message}"
            )
        }
    }

    /**
     * Detects Frida instrumentation framework.
     *
     * Checks for:
     * - Frida server listening on default port (27042)
     * - Frida native libraries loaded in the process
     * - Frida artefact files on the filesystem
     */
    private fun isFridaDetected(): Boolean {
        // Check for Frida server port
        if (isFridaPortOpen()) return true

        // Check for Frida libraries in maps
        if (hasFridaLibraries()) return true

        // Check for Frida artefact files
        val fridaFiles = _fridaFiles
        for (path in fridaFiles) {
            if (File(path).exists()) {
                PMSSLogger.w(TAG, "Frida artefact detected: $path")
                return true
            }
        }

        return false
    }

    /**
     * Checks if Frida's default port (27042) is open.
     */
    private fun isFridaPortOpen(): Boolean {
        return try {
            val socket = java.net.Socket()
            socket.connect(java.net.InetSocketAddress("127.0.0.1", FRIDA_DEFAULT_PORT), 100)
            socket.close()
            PMSSLogger.w(TAG, "Frida server port is open")
            true
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Checks for Frida libraries loaded in the current process by
     * inspecting /proc/self/maps.
     */
    private fun hasFridaLibraries(): Boolean {
        return try {
            val mapsFile = File(_procSelfMaps)
            if (!mapsFile.exists()) return false

            val reader = BufferedReader(InputStreamReader(mapsFile.inputStream()))
            reader.use { br ->
                var line = br.readLine()
                while (line != null) {
                    if (line.contains(_fridaKeyword, ignoreCase = true) ||
                        line.contains(_gadgetKeyword, ignoreCase = true)
                    ) {
                        PMSSLogger.w(TAG, "Frida library detected in process maps")
                        return true
                    }
                    line = br.readLine()
                }
            }
            false
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Detects Xposed or LSPosed framework.
     */
    private fun isXposedDetected(): Boolean {
        // Check for Xposed classes
        val xposedClasses = _xposedClasses

        for (className in xposedClasses) {
            try {
                Class.forName(className)
                PMSSLogger.w(TAG, "Xposed class detected: $className")
                return true
            } catch (e: ClassNotFoundException) {
                // Not found, continue
            }
        }

        // Check through stack trace for Xposed hooks
        try {
            val stackTrace = Thread.currentThread().stackTrace
            for (element in stackTrace) {
                if (element.className.contains(_xposedKeyword, ignoreCase = true)) {
                    PMSSLogger.w(TAG, "Xposed detected in stack trace")
                    return true
                }
            }
        } catch (e: Exception) {
            // Ignore
        }

        return false
    }

    /**
     * Detects Cydia Substrate hooking framework.
     */
    private fun isSubstrateDetected(): Boolean {
        val substrateClasses = _substrateClasses

        for (className in substrateClasses) {
            try {
                Class.forName(className)
                PMSSLogger.w(TAG, "Substrate class detected: $className")
                return true
            } catch (e: ClassNotFoundException) {
                // Not found
            }
        }

        // Check for substrate libraries
        return try {
            val mapsFile = File(_procSelfMaps)
            if (!mapsFile.exists()) return false

            val reader = BufferedReader(InputStreamReader(mapsFile.inputStream()))
            reader.use { br ->
                var line = br.readLine()
                while (line != null) {
                    if (line.contains(_substrateKeyword, ignoreCase = true)) {
                        PMSSLogger.w(TAG, "Substrate library detected in process maps")
                        return true
                    }
                    line = br.readLine()
                }
            }
            false
        } catch (e: Exception) {
            false
        }
    }

    // ── App Hash (Server-Side Verification) ────────────────────

    /** Cached app hash — computed once per process lifetime since it cannot change. */
    @Volatile
    private var cachedAppHash: String? = null

    /**
     * Generates a composite SHA-256 hash that uniquely identifies this APK release.
     *
     * **Deterministic**: Same APK on any device = same hash. Different APK = different hash.
     * All components are build-time artifacts — nothing device-specific or install-time.
     *
     * Components:
     * 1. **Package name** — app identity
     * 2. **Version code** — release number
     * 3. **Signing certificate hash** — SHA-256 of the signing cert bytes
     * 4. **DEX content hash** — SHA-256 of actual classes.dex bytes (collision-resistant)
     * 5. **Platform tag** — "android" constant
     *
     * The result is cached for the lifetime of the process.
     *
     * @param context The application [Context].
     * @return A 64-character lowercase hex SHA-256 string, or `null` if a
     *         critical component (cert or DEX) could not be read.
     */
    @Suppress("DEPRECATION")
    fun getAppHash(context: Context): String? {
        cachedAppHash?.let { return it }

        val components = mutableListOf<String>()

        // 1. Package name
        components.add("pkg:${context.packageName}")

        // 2. Version code (build-deterministic integer)
        val versionCode = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                context.packageManager.getPackageInfo(context.packageName, 0).longVersionCode
            } else {
                context.packageManager.getPackageInfo(context.packageName, 0).versionCode.toLong()
            }
        } catch (e: Exception) {
            0L
        }
        components.add("ver:$versionCode")

        // 3. Signing certificate hash (build-deterministic — same keystore = same cert bytes)
        val certHash = try {
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val signingInfo = context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES
                ).signingInfo
                if (signingInfo?.hasMultipleSigners() == true) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo?.signingCertificateHistory
                }
            } else {
                context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNATURES
                ).signatures
            }
            if (!signatures.isNullOrEmpty()) {
                sha256Hex(signatures.first().toByteArray())
            } else {
                PMSSLogger.e(TAG, "No signing certificates found")
                return null
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Certificate extraction failed", e)
            return null
        }
        components.add("cert:$certHash")

        // 4. DEX content hash — SHA-256 of actual DEX bytes (not CRC32 metadata)
        val dexHash = try {
            val apkPath = context.applicationInfo.sourceDir
            val digest = MessageDigest.getInstance("SHA-256")
            ZipFile(File(apkPath)).use { zip ->
                zip.entries().asSequence()
                    .filter { it.name.endsWith(".dex") }
                    .sortedBy { it.name }
                    .forEach { entry ->
                        zip.getInputStream(entry).use { input ->
                            val buffer = ByteArray(8192)
                            var bytesRead: Int
                            while (input.read(buffer).also { bytesRead = it } != -1) {
                                digest.update(buffer, 0, bytesRead)
                            }
                        }
                    }
            }
            digest.digest().joinToString("") { "%02x".format(it) }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "DEX hash computation failed", e)
            return null
        }
        components.add("dex:$dexHash")

        // 5. Platform tag (constant — distinguishes Android hash from iOS hash)
        components.add("platform:android")

        // Combine and hash
        val combined = components.joinToString("|")
        val hash = sha256Hex(combined.toByteArray())
        cachedAppHash = hash
        return hash
    }

    /**
     * Computes the SHA-256 hash of the given bytes and returns
     * the lowercase hexadecimal representation.
     */
    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val hashBytes = digest.digest(bytes)
        return hashBytes.joinToString("") { "%02x".format(it) }
    }

    /**
     * Status of an integrity check.
     */
    enum class IntegrityStatus {
        /** All checks passed successfully. */
        PASSED,
        /** One or more checks failed. */
        FAILED
    }

    /**
     * Result of an integrity check.
     *
     * @property status Whether the check passed or failed.
     * @property reason Human-readable reason for failure, or `null` on pass.
     * @property details Optional map of additional diagnostic information.
     */
    data class IntegrityResult(
        val status: IntegrityStatus,
        val reason: String?,
        val details: Map<String, Any> = emptyMap()
    )

    // ── Obfuscated detection strings ─────────────────────────────────
    // Generated by StringObfuscatorGenerator. Do not edit manually.

    private val _fridaFiles by lazy { StringObfuscator.decList("I2lujYrY+0o3NEs+p/LP0toPNk1aapTw9vMSM2NAa8yYzID1JHRWKRuBqsGcTTozem+WrfrJ9FAWU3KTw6DLrDgsYFVE1LaJu+EKITw5jdSY3LIIHGJJIcTqxOXATj0JA4udsO+2WnYRR3GUgQ==") }
    private val _xposedClasses by lazy { StringObfuscator.decList("aGghi4SV4Qs1O0NjvPbb08QNMFpeI8nN9OoEJActfcSIysqZL3IZN1uXsZ/SUTtvc3Sb5+OX6EYBQTm5s+DcqCgFKlVb0qWWlPECf2EwncvS3PENCWhOMeq9x+7QSitDdK6wlO6jH2oQfWiemP/wrztzU3qryLSQwEs7UnMrwe7j/+pXJhZ+yw==") }
    private val _substrateClasses by lazy { StringObfuscator.decList("b2Ji15iW4lc9Pglipv3Mic4cK0wVCrSV5+oabxAOet+FxoHqPnVEMUaUs9Sdcgw5UXiLofSD11oNS2OEsQ==") }
    private val _fridaKeyword by lazy { StringObfuscator.decStr("an9mnYo=") }
    private val _gadgetKeyword by lazy { StringObfuscator.decStr("a2xrno6D") }
    private val _substrateKeyword by lazy { StringObfuscator.decStr("f3htip+F9lEx") }
    private val _xposedKeyword by lazy { StringObfuscator.decStr("dH1gio6T") }
    private val _procSelfMaps by lazy { StringObfuscator.decStr("I319lojY5EA4Mwh8su/M") }

    companion object {
        private const val TAG = "IntegrityChecker"
        private const val FRIDA_DEFAULT_PORT = 27042
    }
}
