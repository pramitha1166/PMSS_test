/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.detection

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * Result of a suspicious permission profile scan.
 *
 * @property detected Whether any packages with suspicious permission
 *   combinations were found.
 * @property flaggedPackages List of [FlaggedPackage] entries describing
 *   each package with a suspicious permission profile.
 */
data class SuspiciousPermissionResult(
    val detected: Boolean,
    val flaggedPackages: List<FlaggedPackage>
) {
    companion object {
        /** Result indicating no suspicious permission profiles found. */
        val CLEAN = SuspiciousPermissionResult(detected = false, flaggedPackages = emptyList())
    }
}

/**
 * A package flagged for having a suspicious permission profile.
 *
 * @property packageName The package name of the flagged application.
 * @property matchedProfile Name of the RAT permission profile that
 *   was matched.
 * @property grantedDangerousPermissions The specific dangerous
 *   permissions held by this package.
 * @property riskScore A score from 0-100 indicating how closely
 *   the permission profile matches a known RAT pattern.
 */
data class FlaggedPackage(
    val packageName: String,
    val matchedProfile: String,
    val grantedDangerousPermissions: List<String>,
    val riskScore: Int
)

/**
 * Scans installed applications for suspicious permission combinations
 * that are characteristic of RAT behaviour.
 *
 * ## Known RAT Permission Profiles
 *
 * RATs typically request a distinctive combination of permissions:
 *
 * - **Full Surveillance**: CAMERA + RECORD_AUDIO + ACCESS_FINE_LOCATION +
 *   READ_CONTACTS + READ_CALL_LOG
 * - **SMS Interception**: RECEIVE_SMS + READ_SMS + SEND_SMS +
 *   SYSTEM_ALERT_WINDOW
 * - **Accessibility RAT**: BIND_ACCESSIBILITY_SERVICE + RECEIVE_SMS +
 *   READ_SMS + SYSTEM_ALERT_WINDOW
 * - **Banking Trojan**: BIND_ACCESSIBILITY_SERVICE + SYSTEM_ALERT_WINDOW +
 *   READ_SMS + QUERY_ALL_PACKAGES
 * - **Spyware**: CAMERA + RECORD_AUDIO + READ_SMS + READ_CALL_LOG +
 *   ACCESS_FINE_LOCATION + READ_CONTACTS
 *
 * Each installed package is scored against these profiles. Packages
 * exceeding the [RISK_SCORE_THRESHOLD] are included in the result.
 *
 * ## Thread Safety
 *
 * All methods are thread-safe and may be called from any thread.
 */
class SuspiciousPermissionDetector {

    /**
     * Defines a known RAT permission profile with its name and
     * the set of permissions that constitute the profile.
     */
    private data class PermissionProfile(
        val name: String,
        val permissions: Set<String>,
        val baseScore: Int
    )

    /**
     * Known RAT permission profiles.
     */
    private val ratPermissionProfiles: List<PermissionProfile> = listOf(
        PermissionProfile(
            name = "Full Surveillance RAT",
            permissions = setOf(
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_CONTACTS",
                "android.permission.READ_CALL_LOG"
            ),
            baseScore = 80
        ),
        PermissionProfile(
            name = "SMS Interception RAT",
            permissions = setOf(
                "android.permission.RECEIVE_SMS",
                "android.permission.READ_SMS",
                "android.permission.SEND_SMS",
                "android.permission.SYSTEM_ALERT_WINDOW"
            ),
            baseScore = 85
        ),
        PermissionProfile(
            name = "Accessibility RAT",
            permissions = setOf(
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.RECEIVE_SMS",
                "android.permission.READ_SMS",
                "android.permission.SYSTEM_ALERT_WINDOW"
            ),
            baseScore = 90
        ),
        PermissionProfile(
            name = "Banking Trojan",
            permissions = setOf(
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.READ_SMS",
                "android.permission.QUERY_ALL_PACKAGES"
            ),
            baseScore = 90
        ),
        PermissionProfile(
            name = "Spyware",
            permissions = setOf(
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
                "android.permission.READ_SMS",
                "android.permission.READ_CALL_LOG",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_CONTACTS"
            ),
            baseScore = 85
        ),
        PermissionProfile(
            name = "Keylogger",
            permissions = setOf(
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.INTERNET",
                "android.permission.READ_EXTERNAL_STORAGE"
            ),
            baseScore = 75
        )
    )

    /**
     * System and well-known package prefixes to exclude from scanning.
     *
     * This includes OEM packages plus well-known popular applications
     * that legitimately request camera + microphone + location +
     * contacts + SMS (e.g. messaging apps, social media), which would
     * otherwise match the surveillance/spyware permission profiles.
     */
    private val excludedPrefixes: Set<String> = setOf(
        // System / OEM
        "com.android.",
        "com.google.",
        "com.samsung.",
        "com.sec.",
        "com.qualcomm.",
        "com.huawei.",
        "com.xiaomi.",
        "com.oppo.",
        "com.vivo.",
        "com.oneplus.",
        "com.motorola.",
        "com.lge.",
        "com.htc.",
        "com.asus.",
        "com.sony.",
        "android",
        // Popular messaging / social apps (legitimately need many permissions)
        "com.whatsapp",
        "com.facebook.",
        "com.instagram.android",
        "org.telegram.",
        "com.viber.",
        "com.skype.",
        "com.snapchat.",
        "jp.naver.line.",
        "com.tencent.mm",        // WeChat
        "com.imo.",
        "com.discord",
        "org.signal.",
        "org.thoughtcrime.securesms",
        "com.twitter.",
        "com.zhiliaoapp.",       // TikTok
        "com.ss.android.",       // TikTok variants
        "com.microsoft.teams",
        "us.zoom.videomeetings",
        "com.Slack",
        // Popular productivity / banking / e-commerce
        "com.amazon.",
        "com.ebay.",
        "com.paypal.",
        "com.uber.",
        "com.spotify.",
        "com.netflix."
    )

    /**
     * Well-known app packages that are excluded entirely by full name.
     * These are popular apps that hold many permissions legitimately.
     */
    private val excludedExactPackages: Set<String> = setOf(
        "com.whatsapp",
        "com.whatsapp.w4b",
        "org.telegram.messenger",
        "com.facebook.orca",
        "com.facebook.katana",
        "com.instagram.android",
        "com.discord",
        "org.signal.signal",
        "com.snapchat.android",
        "com.viber.voip",
        "com.skype.raider"
    )

    /**
     * Scans all installed packages for suspicious permission profiles.
     *
     * @param context The application [Context].
     * @return A [SuspiciousPermissionResult] with all flagged packages.
     */
    fun scan(context: Context): SuspiciousPermissionResult {
        val packageManager = context.packageManager
        val flaggedPackages = mutableListOf<FlaggedPackage>()

        try {
            val installedPackages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getInstalledPackages(
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            }

            for (packageInfo in installedPackages) {
                val packageName = packageInfo.packageName ?: continue

                // Skip system apps and well-known manufacturers
                if (isExcluded(packageName)) continue

                // Skip the host app itself
                if (packageName == context.packageName) continue

                val requestedPermissions = packageInfo.requestedPermissions ?: continue
                val permissionSet = requestedPermissions.toSet()

                // Score against each profile
                val bestMatch = scoreAgainstProfiles(permissionSet)
                if (bestMatch != null && bestMatch.second >= RISK_SCORE_THRESHOLD) {
                    val dangerousPermissions = permissionSet.filter { perm ->
                        ratPermissionProfiles.any { profile ->
                            profile.permissions.contains(perm)
                        }
                    }

                    flaggedPackages.add(
                        FlaggedPackage(
                            packageName = packageName,
                            matchedProfile = bestMatch.first,
                            grantedDangerousPermissions = dangerousPermissions,
                            riskScore = bestMatch.second
                        )
                    )

                    PMSSLogger.w(
                        TAG,
                        "Suspicious permissions: $packageName matches " +
                            "'${bestMatch.first}' profile (score: ${bestMatch.second})"
                    )
                }
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error scanning package permissions", e)
        }

        return if (flaggedPackages.isNotEmpty()) {
            SuspiciousPermissionResult(detected = true, flaggedPackages = flaggedPackages)
        } else {
            SuspiciousPermissionResult.CLEAN
        }
    }

    /**
     * Checks a single package's permissions against known RAT profiles.
     *
     * @param packageName The package name to check.
     * @param permissions The set of permissions requested by the package.
     * @return A [FlaggedPackage] if the package is suspicious, `null` otherwise.
     */
    fun checkPackage(packageName: String, permissions: Set<String>): FlaggedPackage? {
        val bestMatch = scoreAgainstProfiles(permissions) ?: return null

        if (bestMatch.second < RISK_SCORE_THRESHOLD) return null

        val dangerousPermissions = permissions.filter { perm ->
            ratPermissionProfiles.any { profile ->
                profile.permissions.contains(perm)
            }
        }

        return FlaggedPackage(
            packageName = packageName,
            matchedProfile = bestMatch.first,
            grantedDangerousPermissions = dangerousPermissions,
            riskScore = bestMatch.second
        )
    }

    /**
     * Scores a set of permissions against all known RAT profiles
     * and returns the best (highest scoring) match.
     *
     * @param permissions The permissions to score.
     * @return A pair of (profile name, score) for the best match,
     *   or `null` if no profile reaches the minimum threshold.
     */
    internal fun scoreAgainstProfiles(
        permissions: Set<String>
    ): Pair<String, Int>? {
        var bestProfile: String? = null
        var bestScore = 0

        for (profile in ratPermissionProfiles) {
            val matchCount = profile.permissions.count { it in permissions }
            val totalRequired = profile.permissions.size

            if (matchCount == 0) continue

            // Calculate match ratio
            val matchRatio = matchCount.toDouble() / totalRequired.toDouble()

            // Score = baseScore * matchRatio
            // Full match gets the full baseScore, partial matches get proportional
            val score = (profile.baseScore * matchRatio).toInt()

            if (score > bestScore) {
                bestScore = score
                bestProfile = profile.name
            }
        }

        return if (bestProfile != null && bestScore >= MINIMUM_SCORE) {
            Pair(bestProfile, bestScore)
        } else {
            null
        }
    }

    /**
     * Checks whether a package name should be excluded from scanning.
     */
    private fun isExcluded(packageName: String): Boolean {
        if (excludedExactPackages.contains(packageName)) return true
        return excludedPrefixes.any { prefix -> packageName.startsWith(prefix) }
    }

    companion object {
        private const val TAG = "SuspiciousPermDetector"

        /**
         * Minimum risk score to report a package as suspicious.
         * Packages below this threshold are considered low-risk.
         *
         * Raised from 60 to 70 to reduce false positives on apps
         * that legitimately request many permissions (messaging,
         * social media). At 70, an app needs to match 80%+ of a
         * profile with baseScore 85+ to be flagged.
         */
        internal const val RISK_SCORE_THRESHOLD = 70

        /**
         * Absolute minimum score before a profile match is considered.
         */
        private const val MINIMUM_SCORE = 30
    }
}
