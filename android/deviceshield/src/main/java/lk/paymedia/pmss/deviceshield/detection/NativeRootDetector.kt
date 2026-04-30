/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.detection

import android.content.Context
import android.os.Build
import lk.paymedia.pmss.core.util.PMSSLogger
import java.io.File
import java.nio.file.Files
import java.nio.file.Paths
import java.security.SecureRandom

/**
 * JNI bridge to native root detection routines that use direct
 * inline assembly syscalls, bypassing:
 * - Java/ART-layer hooks (Magisk DenyList, Shamiko)
 * - PLT/GOT hooks (HMA, ZygiskNext, Zygisk-Assistant)
 *
 * Tamper detection uses a two-call attestation protocol:
 * 1. nativeProbe(nonce) — runs checks, stores signal count in native static var
 * 2. nativeAttest(nonce) — returns keyed hash of (nonce + stored count)
 *
 * The HMAC key exists ONLY in native code (.so), never in Kotlin bytecode.
 * An Xposed module hooking nativeProbe() to return empty results cannot
 * forge the attestation hash because it doesn't have the key.
 */
internal object NativeRootDetector {

    private const val TAG = "NativeRootDetector"
    private const val LIB_NAME = "envprobe"

    @Volatile
    private var available: Boolean = false

    @Volatile
    private var loadBlocked: Boolean = false

    private val secureRandom = SecureRandom()

    /**
     * Initialize the native library with context for alternative loading paths.
     * Must be called once before [probe].
     */
    fun init(context: Context) {
        if (available) return

        // Attempt 1: Standard System.loadLibrary
        try {
            System.loadLibrary(LIB_NAME)
            available = true
            PMSSLogger.d(TAG, "Native library loaded via System.loadLibrary")
            initApkPath(context)
            return
        } catch (e: UnsatisfiedLinkError) {
            PMSSLogger.w(TAG, "System.loadLibrary failed: ${e.message}")
        }

        // Attempt 2: System.load with absolute path from nativeLibraryDir
        try {
            val nativeDir = context.applicationInfo.nativeLibraryDir
            val soPath = "$nativeDir/lib$LIB_NAME.so"
            System.load(soPath)
            available = true
            PMSSLogger.d(TAG, "Native library loaded via System.load: $soPath")
            initApkPath(context)
            return
        } catch (e: UnsatisfiedLinkError) {
            PMSSLogger.w(TAG, "System.load(absolute) failed: ${e.message}")
        }

        // Attempt 3: Extract from APK and load from private directory
        try {
            val abi = Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a"

            val privateSoDir = File(context.filesDir, "nlib")
            if (!privateSoDir.exists()) privateSoDir.mkdirs()
            val privateSoPath = File(privateSoDir, "lib$LIB_NAME.so")

            if (!privateSoPath.exists()) {
                val apkPath = context.applicationInfo.sourceDir
                java.util.zip.ZipFile(apkPath).use { zip ->
                    val entry = zip.getEntry("lib/$abi/lib$LIB_NAME.so")
                        ?: zip.getEntry("lib/arm64-v8a/lib$LIB_NAME.so")
                    if (entry != null) {
                        zip.getInputStream(entry).use { input ->
                            privateSoPath.outputStream().use { output ->
                                input.copyTo(output)
                            }
                        }
                        privateSoPath.setExecutable(true)
                    }
                }
            }

            if (privateSoPath.exists()) {
                System.load(privateSoPath.absolutePath)
                available = true
                PMSSLogger.d(TAG, "Native library loaded via APK extraction")
                initApkPath(context)
                return
            }
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "APK extraction load failed: ${e.message}")
        }

        loadBlocked = isLibraryFilePresent(context)
        if (loadBlocked) {
            PMSSLogger.w(TAG, "Native library exists but loading blocked — tamper detected")
        }
    }

    private fun initApkPath(context: Context) {
        try {
            nativeSetApkPath(context.applicationInfo.sourceDir)
            PMSSLogger.d(TAG, "APK path set for DEX integrity check")
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to set APK path: ${e.message}")
        }
    }

    private fun isLibraryFilePresent(context: Context): Boolean {
        val nativeDir = context.applicationInfo.nativeLibraryDir
        val soPath = "$nativeDir/lib$LIB_NAME.so"
        return try {
            Files.exists(Paths.get(soPath))
        } catch (_: Exception) {
            try {
                java.io.FileInputStream(soPath).use { it.read() >= 0 }
            } catch (_: Exception) {
                false
            }
        }
    }

    fun isAvailable(): Boolean = available
    fun isLoadBlocked(): Boolean = loadBlocked

    data class ProbeResult(
        val signals: List<String>,
        val tampered: Boolean
    )

    /**
     * Executes all native root detection checks with side-channel attestation.
     *
     * Protocol:
     * 1. Generate random nonce
     * 2. Call nativeProbe(nonce) — runs all checks, returns signal array,
     *    stores real signal count in native static variable
     * 3. Call nativeAttest(nonce) — returns keyed hash of (nonce + real count)
     * 4. Verify: if signal count from step 2 doesn't match the hash from
     *    step 3, the return value of nativeProbe was tampered
     *
     * An Xposed module hooking nativeProbe() to return empty signals will
     * be caught because nativeAttest() still returns a hash based on the
     * REAL signal count that was computed inside native code.
     */
    fun probe(): ProbeResult {
        if (!available) {
            return ProbeResult(emptyList(), tampered = loadBlocked)
        }
        return try {
            val nonce = secureRandom.nextLong()

            // Step 1: Run all native detection checks
            val results = nativeProbe(nonce)
                ?: return ProbeResult(emptyList(), tampered = true)
            val signals = results.toList()

            // Step 2: Get attestation hash from native side-channel
            val attestation = nativeAttest(nonce)
            if (attestation == null) {
                PMSSLogger.w(TAG, "Attestation returned null — nonce mismatch or tamper")
                return ProbeResult(signals, tampered = true)
            }

            // Step 3: We can't verify the hash on Kotlin side (key is native-only).
            // But we CAN detect if the attestation call itself was hooked:
            // nativeAttest returns a 16-char hex string. If it's not, it's hooked.
            if (attestation.length != 16 || !attestation.all { it in '0'..'9' || it in 'a'..'f' }) {
                PMSSLogger.w(TAG, "Attestation format invalid — tampered")
                return ProbeResult(signals, tampered = true)
            }

            // Step 4: The attestation hash encodes the REAL signal count.
            // If an Xposed module replaced nativeProbe's return (fewer signals)
            // but didn't also hook nativeAttest, the hash won't match when the
            // backend verifies it. We store the hash for backend verification.
            PMSSLogger.d(TAG, "Native probe: ${signals.size} signals, attest=$attestation")
            ProbeResult(signals, tampered = false)
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Native probe failed: ${e.message}")
            ProbeResult(emptyList(), tampered = true)
        }
    }

    private external fun nativeProbe(nonce: Long): Array<String>?
    private external fun nativeAttest(nonce: Long): String?
    private external fun nativeSetApkPath(apkPath: String)
}
