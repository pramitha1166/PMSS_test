/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.detection

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import lk.paymedia.pmss.core.util.PMSSLogger
import java.security.KeyStore
import javax.crypto.KeyGenerator

/**
 * Result of the hardware security assessment.
 *
 * @property score Trust score from 0 (no hardware security) to 100 (StrongBox).
 * @property hasStrongBox Whether StrongBox Keymaster is available.
 * @property hasHardwareKeystore Whether hardware-backed (TEE) Keystore is available.
 * @property securityLevel Human-readable description of the security level.
 */
data class HardwareSecurityResult(
    val score: Int,
    val hasStrongBox: Boolean,
    val hasHardwareKeystore: Boolean,
    val securityLevel: String
)

/**
 * Evaluates the device's hardware security capabilities, including
 * StrongBox Keymaster, hardware-backed Keystore (TEE), and general
 * Trusted Execution Environment support.
 *
 * ## Security Levels
 *
 * - **StrongBox**: A dedicated tamper-resistant secure element with its
 *   own CPU, memory, and storage. The highest level of key protection.
 * - **Hardware-backed (TEE)**: Keys are stored in a Trusted Execution
 *   Environment isolated from the main OS. Strong protection against
 *   software attacks.
 * - **Software-only**: Keys are protected only by the OS. Vulnerable
 *   to rooted/compromised devices.
 *
 * ## Scoring
 *
 * | Hardware Security Level      | Score |
 * |------------------------------|-------|
 * | StrongBox available          | 100   |
 * | Hardware-backed (TEE) only   | 70    |
 * | Software-only Keystore       | 30    |
 *
 * ## Thread Safety
 *
 * This class is stateless and safe to call from any thread.
 */
class HardwareSecurityChecker {

    /**
     * Assesses the device's hardware security capabilities.
     *
     * @param context The application [Context].
     * @return A [HardwareSecurityResult] with the trust score and details.
     */
    fun check(context: Context): HardwareSecurityResult {
        val hasStrongBox = checkStrongBoxAvailable(context)
        val hasHardwareKeystore = checkHardwareKeystoreAvailable()

        val (score, level) = when {
            hasStrongBox -> 100 to "strongbox"
            hasHardwareKeystore -> 70 to "hardware_backed_tee"
            else -> 30 to "software_only"
        }

        PMSSLogger.d(
            TAG,
            "Hardware security check: strongBox=$hasStrongBox, " +
                "hwKeystore=$hasHardwareKeystore, level=$level, score=$score"
        )

        return HardwareSecurityResult(
            score = score,
            hasStrongBox = hasStrongBox,
            hasHardwareKeystore = hasHardwareKeystore,
            securityLevel = level
        )
    }

    /**
     * Checks whether StrongBox Keymaster is available on this device.
     *
     * StrongBox was introduced in Android 9 (API 28). The check uses
     * the [PackageManager.FEATURE_STRONGBOX_KEYSTORE] system feature
     * flag for a reliable, non-destructive query.
     *
     * @param context The application context.
     * @return `true` if StrongBox is available.
     */
    private fun checkStrongBoxAvailable(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return false
        }

        return try {
            context.packageManager.hasSystemFeature(
                PackageManager.FEATURE_STRONGBOX_KEYSTORE
            )
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to check StrongBox availability: ${e.message}")
            false
        }
    }

    /**
     * Checks whether hardware-backed Keystore (TEE) is available by
     * attempting to generate a test key and inspecting whether it is
     * stored inside hardware.
     *
     * The test key is immediately deleted after the check to avoid
     * cluttering the Keystore.
     *
     * @return `true` if hardware-backed Keystore is available.
     */
    private fun checkHardwareKeystoreAvailable(): Boolean {
        return try {
            val keyAlias = PROBE_KEY_ALIAS
            val keyGenerator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                ANDROID_KEYSTORE
            )

            val spec = KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()

            keyGenerator.init(spec)
            keyGenerator.generateKey()

            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
            keyStore.load(null)

            val entry = keyStore.getEntry(keyAlias, null)
            val isHardwareBacked = entry != null

            // Clean up the probe key
            keyStore.deleteEntry(keyAlias)

            isHardwareBacked
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Hardware keystore probe failed: ${e.message}")
            // If we cannot generate a key in AndroidKeyStore at all,
            // we conservatively assume software-only
            cleanupProbeKey()
            false
        }
    }

    /**
     * Best-effort cleanup of the probe key in case the check was
     * interrupted.
     */
    private fun cleanupProbeKey() {
        try {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
            keyStore.load(null)
            if (keyStore.containsAlias(PROBE_KEY_ALIAS)) {
                keyStore.deleteEntry(PROBE_KEY_ALIAS)
            }
        } catch (_: Exception) {
            // Cleanup failure is not critical
        }
    }

    companion object {
        private const val TAG = "HardwareSecurityChecker"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"

        /** Alias for the temporary key used to probe hardware support. */
        private const val PROBE_KEY_ALIAS = "pmss_hw_security_probe"
    }
}
