/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.detection

import android.app.KeyguardManager
import android.content.Context
import androidx.biometric.BiometricManager
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * Result of the screen lock posture assessment.
 *
 * @property score Trust score from 0 (no screen lock) to 100 (biometric + PIN).
 * @property isDeviceSecure Whether a PIN, pattern, or password is set.
 * @property isBiometricAvailable Whether strong biometrics are enrolled.
 * @property lockType Human-readable description of the active lock type.
 */
data class ScreenLockResult(
    val score: Int,
    val isDeviceSecure: Boolean,
    val isBiometricAvailable: Boolean,
    val lockType: String
)

/**
 * Assesses the device's screen lock and biometric authentication posture.
 *
 * A device with both biometric authentication (fingerprint, face) and a
 * fallback PIN/pattern/password is considered most secure. A device with
 * no screen lock protection at all receives the lowest score.
 *
 * ## Scoring
 *
 * | Condition                           | Score |
 * |-------------------------------------|-------|
 * | Biometric + PIN/pattern/password    | 100   |
 * | PIN/pattern/password only           | 70    |
 * | No screen lock                      | 0     |
 *
 * ## Thread Safety
 *
 * This class is stateless and safe to call from any thread.
 */
class ScreenLockChecker {

    /**
     * Checks the screen lock and biometric posture of the device.
     *
     * @param context The application [Context].
     * @return A [ScreenLockResult] with the trust score and lock details.
     */
    fun check(context: Context): ScreenLockResult {
        val isDeviceSecure = checkDeviceSecure(context)
        val isBiometricAvailable = checkBiometricAvailable(context)

        val (score, lockType) = when {
            isDeviceSecure && isBiometricAvailable -> {
                100 to "biometric_and_credential"
            }
            isDeviceSecure -> {
                70 to "credential_only"
            }
            else -> {
                0 to "none"
            }
        }

        PMSSLogger.d(
            TAG,
            "Screen lock check: secure=$isDeviceSecure, " +
                "biometric=$isBiometricAvailable, type=$lockType, score=$score"
        )

        return ScreenLockResult(
            score = score,
            isDeviceSecure = isDeviceSecure,
            isBiometricAvailable = isBiometricAvailable,
            lockType = lockType
        )
    }

    /**
     * Checks whether the device has a secure lock screen (PIN, pattern,
     * or password) configured.
     *
     * @param context The application context.
     * @return `true` if the device has a secure screen lock.
     */
    private fun checkDeviceSecure(context: Context): Boolean {
        return try {
            val keyguardManager = context.getSystemService(
                Context.KEYGUARD_SERVICE
            ) as? KeyguardManager
            keyguardManager?.isDeviceSecure ?: false
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to check device secure status: ${e.message}")
            false
        }
    }

    /**
     * Checks whether strong biometric authentication (fingerprint, iris,
     * face with depth) is available and enrolled on the device.
     *
     * @param context The application context.
     * @return `true` if strong biometrics can be used for authentication.
     */
    private fun checkBiometricAvailable(context: Context): Boolean {
        return try {
            val biometricManager = BiometricManager.from(context)
            val result = biometricManager.canAuthenticate(
                BiometricManager.Authenticators.BIOMETRIC_STRONG
            )
            result == BiometricManager.BIOMETRIC_SUCCESS
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to check biometric availability: ${e.message}")
            false
        }
    }

    companion object {
        private const val TAG = "ScreenLockChecker"
    }
}
