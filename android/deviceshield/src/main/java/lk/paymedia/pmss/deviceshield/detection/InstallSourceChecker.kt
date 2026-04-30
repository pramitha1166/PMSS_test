/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.detection

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * Result of the install source verification.
 *
 * @property score Trust score from 0 (unknown source) to 100 (trusted store).
 * @property installerPackage The package name of the installer, or `null` if
 *   the app was sideloaded or the installer is unknown.
 * @property sourceCategory Human-readable classification of the install source.
 */
data class InstallSourceResult(
    val score: Int,
    val installerPackage: String?,
    val sourceCategory: String
)

/**
 * Checks how the host application was installed on the device.
 *
 * Applications installed from the Google Play Store are considered fully
 * trusted. Known alternative app stores (Samsung, Huawei, Amazon) receive
 * a moderate trust score. Sideloaded applications (no installer) receive
 * the lowest trust score.
 *
 * ## Scoring
 *
 * | Install Source               | Score |
 * |------------------------------|-------|
 * | Google Play Store            | 100   |
 * | Known alternative store      | 60    |
 * | Sideloaded (null installer)  | 20    |
 *
 * ## API Compatibility
 *
 * On Android 11 (API 30+), [PackageManager.getInstallSourceInfo] is used
 * for richer metadata. On older versions, the deprecated
 * [PackageManager.getInstallerPackageName] is used as a fallback.
 *
 * ## Thread Safety
 *
 * This class is stateless and safe to call from any thread.
 */
class InstallSourceChecker {

    /**
     * Checks the install source of the host application.
     *
     * @param context The application [Context].
     * @param trustedInstallers Set of additional package names considered
     *   trusted (beyond the Google Play Store).
     * @return An [InstallSourceResult] with the trust score and source details.
     */
    fun check(context: Context, trustedInstallers: Set<String>): InstallSourceResult {
        val installerPackage = getInstallerPackage(context)

        val (score, category) = when {
            installerPackage == GOOGLE_PLAY_STORE -> {
                100 to "google_play_store"
            }
            installerPackage != null && installerPackage in trustedInstallers -> {
                60 to "known_alternative_store"
            }
            installerPackage != null && installerPackage in KNOWN_STORES -> {
                60 to "known_alternative_store"
            }
            installerPackage == null -> {
                20 to "sideloaded"
            }
            else -> {
                20 to "unknown_installer"
            }
        }

        PMSSLogger.d(
            TAG,
            "Install source check: installer=$installerPackage, " +
                "category=$category, score=$score"
        )

        return InstallSourceResult(
            score = score,
            installerPackage = installerPackage,
            sourceCategory = category
        )
    }

    /**
     * Retrieves the installer package name for the host application.
     *
     * Uses [PackageManager.getInstallSourceInfo] on API 30+ and falls
     * back to the deprecated [PackageManager.getInstallerPackageName]
     * on older versions.
     *
     * @param context The application context.
     * @return The installer package name, or `null` if sideloaded/unknown.
     */
    private fun getInstallerPackage(context: Context): String? {
        return try {
            val packageName = context.packageName
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val sourceInfo = context.packageManager.getInstallSourceInfo(packageName)
                sourceInfo.installingPackageName
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getInstallerPackageName(packageName)
            }
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to get install source info: ${e.message}")
            null
        }
    }

    companion object {
        private const val TAG = "InstallSourceChecker"

        /** Google Play Store installer package name. */
        private const val GOOGLE_PLAY_STORE = "com.android.vending"

        /** Known alternative app stores with moderate trust. */
        private val KNOWN_STORES = setOf(
            "com.sec.android.app.samsungapps",  // Samsung Galaxy Store
            "com.huawei.appmarket",              // Huawei AppGallery
            "com.amazon.venezia",                // Amazon Appstore
            "com.xiaomi.market",                 // Xiaomi Mi Store
            "com.oppo.market",                   // OPPO App Market
            "com.heytap.market",                 // OPPO/Realme/OnePlus
            "com.vivo.appstore"                  // Vivo App Store
        )
    }
}
