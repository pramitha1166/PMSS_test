/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.detection

import android.content.Context
import android.provider.Settings
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * Result of the developer options assessment.
 *
 * @property score Trust score from 0 (highest risk) to 100 (no dev options).
 * @property isDeveloperOptionsEnabled Whether developer options are enabled.
 * @property isAdbEnabled Whether USB debugging (ADB) is enabled.
 * @property isMockLocationEnabled Whether mock location providers are enabled.
 */
data class DeveloperOptionsResult(
    val score: Int,
    val isDeveloperOptionsEnabled: Boolean,
    val isAdbEnabled: Boolean,
    val isMockLocationEnabled: Boolean
)

/**
 * Checks the state of developer options, USB debugging (ADB), and mock
 * location settings on the device.
 *
 * Developer options in themselves are not a direct security threat, but
 * ADB access and mock locations can be used for exploitation or fraud.
 *
 * ## Scoring
 *
 * | Condition                                       | Score |
 * |-------------------------------------------------|-------|
 * | Dev options OFF, ADB OFF                        | 100   |
 * | Dev options ON, ADB OFF                         | 50    |
 * | Dev options ON, ADB ON                          | 20    |
 *
 * Mock location is tracked separately and does not directly affect the
 * primary score, but is reported for policy evaluation.
 *
 * ## Thread Safety
 *
 * This class is stateless and safe to call from any thread.
 */
class DeveloperOptionsChecker {

    /**
     * Checks developer options, ADB, and mock location settings.
     *
     * @param context The application [Context].
     * @return A [DeveloperOptionsResult] with the trust score and details.
     */
    fun check(context: Context): DeveloperOptionsResult {
        val isDeveloperOptionsEnabled = checkDeveloperOptionsEnabled(context)
        val isAdbEnabled = checkAdbEnabled(context)
        val isMockLocationEnabled = checkMockLocationEnabled(context)

        val score = when {
            !isDeveloperOptionsEnabled -> 100
            isDeveloperOptionsEnabled && !isAdbEnabled -> 50
            isDeveloperOptionsEnabled && isAdbEnabled -> 20
            else -> 100
        }

        PMSSLogger.d(
            TAG,
            "Developer options check: devOptions=$isDeveloperOptionsEnabled, " +
                "adb=$isAdbEnabled, mockLocation=$isMockLocationEnabled, score=$score"
        )

        return DeveloperOptionsResult(
            score = score,
            isDeveloperOptionsEnabled = isDeveloperOptionsEnabled,
            isAdbEnabled = isAdbEnabled,
            isMockLocationEnabled = isMockLocationEnabled
        )
    }

    /**
     * Checks whether developer options are enabled on the device.
     *
     * @param context The application context.
     * @return `true` if developer options are enabled.
     */
    private fun checkDeveloperOptionsEnabled(context: Context): Boolean {
        return try {
            val value = Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
                0
            )
            value == 1
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to check developer options: ${e.message}")
            false
        }
    }

    /**
     * Checks whether USB debugging (ADB) is enabled.
     *
     * @param context The application context.
     * @return `true` if ADB is enabled.
     */
    private fun checkAdbEnabled(context: Context): Boolean {
        return try {
            val value = Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.ADB_ENABLED,
                0
            )
            value == 1
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to check ADB status: ${e.message}")
            false
        }
    }

    /**
     * Checks whether mock location providers are enabled.
     *
     * On older API levels, this checks the deprecated
     * `ALLOW_MOCK_LOCATION` setting. On newer levels, mock locations
     * are app-specific and this check may return false even when a
     * mock location app is active.
     *
     * @param context The application context.
     * @return `true` if mock locations are enabled or allowed.
     */
    private fun checkMockLocationEnabled(context: Context): Boolean {
        return try {
            @Suppress("DEPRECATION")
            val value = Settings.Secure.getInt(
                context.contentResolver,
                Settings.Secure.ALLOW_MOCK_LOCATION,
                0
            )
            value == 1
        } catch (e: Exception) {
            // On newer API levels, this setting may not exist
            PMSSLogger.d(TAG, "Mock location setting not available: ${e.message}")
            false
        }
    }

    companion object {
        private const val TAG = "DeveloperOptionsChecker"
    }
}
