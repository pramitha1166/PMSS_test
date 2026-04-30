/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.detection

import android.os.Build
import lk.paymedia.pmss.core.util.PMSSLogger
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

/**
 * Result of the OS version and security patch assessment.
 *
 * @property score Trust score from 0 (severely outdated) to 100 (fully current).
 * @property sdkInt The device's [Build.VERSION.SDK_INT].
 * @property securityPatchLevel The device's security patch date string (e.g. "2025-06-01").
 * @property osAgeBracket Human-readable description of how current the OS is.
 * @property patchAgeMonths Number of months since the security patch was released.
 */
data class OSVersionResult(
    val score: Int,
    val sdkInt: Int,
    val securityPatchLevel: String,
    val osAgeBracket: String,
    val patchAgeMonths: Int
)

/**
 * Evaluates the device's operating system version and security patch level
 * to determine how well-maintained the device is from a security standpoint.
 *
 * ## Scoring Criteria
 *
 * | Condition                                        | Score |
 * |--------------------------------------------------|-------|
 * | Latest OS + security patch within 3 months       | 100   |
 * | OS within 2 versions, patch within 6 months      | 70    |
 * | OS within 3 versions, patch within 12 months     | 40    |
 * | Older than the above                             | 10    |
 *
 * The "latest OS" is determined by [LATEST_SDK_INT], which should be
 * updated with each new Android release.
 *
 * ## Thread Safety
 *
 * This class is stateless and safe to call from any thread.
 */
class OSVersionChecker {

    /**
     * Checks the device's OS version and security patch level.
     *
     * @return An [OSVersionResult] with the computed trust score.
     */
    fun check(): OSVersionResult {
        val sdkInt = Build.VERSION.SDK_INT
        val securityPatch = Build.VERSION.SECURITY_PATCH ?: ""
        val patchAgeMonths = calculatePatchAgeMonths(securityPatch)
        val osVersionDelta = LATEST_SDK_INT - sdkInt

        val (score, bracket) = evaluateScore(osVersionDelta, patchAgeMonths)

        PMSSLogger.d(
            TAG,
            "OS version check: SDK=$sdkInt, patch=$securityPatch, " +
                "patchAge=${patchAgeMonths}mo, delta=$osVersionDelta, score=$score"
        )

        return OSVersionResult(
            score = score,
            sdkInt = sdkInt,
            securityPatchLevel = securityPatch,
            osAgeBracket = bracket,
            patchAgeMonths = patchAgeMonths
        )
    }

    /**
     * Evaluates the score and bracket based on OS version delta and
     * security patch age.
     *
     * @param osVersionDelta Number of SDK versions behind the latest.
     * @param patchAgeMonths Number of months since the security patch.
     * @return A pair of (score, bracket description).
     */
    private fun evaluateScore(osVersionDelta: Int, patchAgeMonths: Int): Pair<Int, String> {
        return when {
            osVersionDelta <= 1 && patchAgeMonths <= 3 -> {
                100 to "current"
            }
            osVersionDelta <= 2 && patchAgeMonths <= 6 -> {
                70 to "slightly_outdated"
            }
            osVersionDelta <= 3 && patchAgeMonths <= 12 -> {
                40 to "outdated"
            }
            else -> {
                10 to "severely_outdated"
            }
        }
    }

    /**
     * Parses the security patch date string and calculates how many
     * months have elapsed since that date.
     *
     * @param securityPatch The security patch level string (e.g. "2025-06-01").
     * @return The number of months between the patch date and now, or
     *   [Int.MAX_VALUE] if the date cannot be parsed.
     */
    private fun calculatePatchAgeMonths(securityPatch: String): Int {
        return try {
            val format = SimpleDateFormat(PATCH_DATE_FORMAT, Locale.US)
            val patchDate: Date = format.parse(securityPatch) ?: return Int.MAX_VALUE

            val patchCalendar = Calendar.getInstance().apply { time = patchDate }
            val nowCalendar = Calendar.getInstance()

            val yearDiff = nowCalendar.get(Calendar.YEAR) - patchCalendar.get(Calendar.YEAR)
            val monthDiff = nowCalendar.get(Calendar.MONTH) - patchCalendar.get(Calendar.MONTH)
            val totalMonths = yearDiff * 12 + monthDiff

            maxOf(totalMonths, 0)
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to parse security patch date: $securityPatch")
            Int.MAX_VALUE
        }
    }

    companion object {
        private const val TAG = "OSVersionChecker"

        /**
         * The latest Android SDK_INT as of the last SDK update.
         * Update this value when a new Android version is released.
         * Android 15 = API 35.
         */
        const val LATEST_SDK_INT = 35

        /** Date format used by Android's SECURITY_PATCH string. */
        private const val PATCH_DATE_FORMAT = "yyyy-MM-dd"
    }
}
