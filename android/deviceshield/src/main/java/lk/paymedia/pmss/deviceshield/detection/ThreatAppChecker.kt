/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.detection

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * Result of the threat app scanning.
 *
 * @property score Trust score from 0 (known RAT/malware) to 100 (no threats).
 * @property detectedThreatApps List of detected threat app package names
 *   with their classification.
 * @property suspiciousAppCount Number of suspicious (non-malware) apps found.
 * @property malwareAppCount Number of known RAT/malware apps found.
 */
data class ThreatAppResult(
    val score: Int,
    val detectedThreatApps: List<DetectedThreatApp>,
    val suspiciousAppCount: Int,
    val malwareAppCount: Int
)

/**
 * Represents a single detected threat application.
 *
 * @property packageName The Android package name.
 * @property category The threat category classification.
 */
data class DetectedThreatApp(
    val packageName: String,
    val category: ThreatAppCategory
)

/**
 * Classification of threat applications.
 */
enum class ThreatAppCategory {
    /** Remote access trojan — highest risk. */
    RAT,

    /** Spyware or surveillance application. */
    SPYWARE,

    /** Stalkerware or monitoring application. */
    STALKERWARE,

    /** Application with suspicious accessibility service usage. */
    SUSPICIOUS_ACCESSIBILITY,

    /** Known dual-use tool that can be misused. */
    DUAL_USE_TOOL
}

/**
 * Scans installed packages against a built-in threat database of known
 * RATs, spyware, stalkerware, and malicious accessibility applications.
 *
 * ## Scoring
 *
 * | Condition                          | Score |
 * |------------------------------------|-------|
 * | No threats detected                | 100   |
 * | Suspicious apps detected only      | 50    |
 * | Known RAT/malware detected         | 0     |
 *
 * ## Thread Safety
 *
 * This class is stateless and safe to call from any thread.
 */
class ThreatAppChecker {

    /**
     * Scans installed applications against the threat database.
     *
     * @param context The application [Context].
     * @return A [ThreatAppResult] with the trust score and threat details.
     */
    fun check(context: Context): ThreatAppResult {
        val detectedThreats = mutableListOf<DetectedThreatApp>()

        // Get installed packages
        val installedPackages = getInstalledPackageNames(context)

        // Check against RAT/malware database
        for (pkg in installedPackages) {
            val category = classifyPackage(pkg)
            if (category != null) {
                detectedThreats.add(DetectedThreatApp(pkg, category))
                PMSSLogger.w(TAG, "Threat app detected: $pkg (${category.name})")
            }
        }

        val malwareCount = detectedThreats.count {
            it.category == ThreatAppCategory.RAT ||
                it.category == ThreatAppCategory.SPYWARE
        }
        val suspiciousCount = detectedThreats.count {
            it.category != ThreatAppCategory.RAT &&
                it.category != ThreatAppCategory.SPYWARE
        }

        val score = when {
            malwareCount > 0 -> 0
            suspiciousCount > 0 -> 50
            else -> 100
        }

        PMSSLogger.d(
            TAG,
            "Threat app check: total=${detectedThreats.size}, " +
                "malware=$malwareCount, suspicious=$suspiciousCount, score=$score"
        )

        return ThreatAppResult(
            score = score,
            detectedThreatApps = detectedThreats.toList(),
            suspiciousAppCount = suspiciousCount,
            malwareAppCount = malwareCount
        )
    }

    /**
     * Returns the list of installed package names on the device.
     */
    private fun getInstalledPackageNames(context: Context): List<String> {
        return try {
            @Suppress("DEPRECATION")
            context.packageManager
                .getInstalledApplications(PackageManager.GET_META_DATA)
                .map { it.packageName }
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to get installed packages: ${e.message}")
            emptyList()
        }
    }

    /**
     * Classifies a package against the built-in threat database.
     *
     * @param packageName The package name to classify.
     * @return The [ThreatAppCategory] if the package is known, or `null`.
     */
    private fun classifyPackage(packageName: String): ThreatAppCategory? {
        KNOWN_RATS[packageName]?.let { return it }
        KNOWN_SPYWARE[packageName]?.let { return it }
        KNOWN_STALKERWARE[packageName]?.let { return it }
        KNOWN_SUSPICIOUS_ACCESSIBILITY[packageName]?.let { return it }
        KNOWN_DUAL_USE[packageName]?.let { return it }
        return null
    }

    companion object {
        private const val TAG = "ThreatAppChecker"

        /** Known Remote Access Trojans (RATs) and banking trojan droppers. */
        private val KNOWN_RATS = mapOf(
            "com.tencent.ig.hack" to ThreatAppCategory.RAT,
            "com.droidjack.server" to ThreatAppCategory.RAT,
            "com.dark.comet" to ThreatAppCategory.RAT,
            "com.androrat" to ThreatAppCategory.RAT,
            "com.spynote.server" to ThreatAppCategory.RAT,
            "com.ahmyth.server" to ThreatAppCategory.RAT,
            "com.metasploit.stage" to ThreatAppCategory.RAT,
            "com.sandrorat" to ThreatAppCategory.RAT,
            "com.dendroid.server" to ThreatAppCategory.RAT,
            "com.omnirat.server" to ThreatAppCategory.RAT,
            // Banking trojan dropper — phishing campaign targeting mobile banking users
            "app.xrbzv.wxedw" to ThreatAppCategory.RAT
        )

        /** Known spyware applications. */
        private val KNOWN_SPYWARE = mapOf(
            "com.flexispy" to ThreatAppCategory.SPYWARE,
            "com.mobilespy" to ThreatAppCategory.SPYWARE,
            "com.thetruthspy" to ThreatAppCategory.SPYWARE,
            "com.spyera.android" to ThreatAppCategory.SPYWARE,
            "com.hoverwatch" to ThreatAppCategory.SPYWARE,
            "com.phonesheriff.android" to ThreatAppCategory.SPYWARE,
            "com.iKeyMonitor.app" to ThreatAppCategory.SPYWARE,
            "com.xnspy.app" to ThreatAppCategory.SPYWARE,
            "com.cocospy.app" to ThreatAppCategory.SPYWARE,
            "com.minspy.app" to ThreatAppCategory.SPYWARE
        )

        /** Known stalkerware/monitoring applications. */
        private val KNOWN_STALKERWARE = mapOf(
            "com.mspy" to ThreatAppCategory.STALKERWARE,
            "com.cerberusapp" to ThreatAppCategory.STALKERWARE,
            "com.parentalcontrol.spy" to ThreatAppCategory.STALKERWARE,
            "com.track.phone.spy" to ThreatAppCategory.STALKERWARE,
            "com.eyezy.app" to ThreatAppCategory.STALKERWARE,
            "com.clevguard.app" to ThreatAppCategory.STALKERWARE,
            "com.spyic.app" to ThreatAppCategory.STALKERWARE,
            "com.letmespy.app" to ThreatAppCategory.STALKERWARE
        )

        /** Applications with suspicious accessibility service usage. */
        private val KNOWN_SUSPICIOUS_ACCESSIBILITY = mapOf(
            "com.screenclicker" to ThreatAppCategory.SUSPICIOUS_ACCESSIBILITY,
            "com.autoclicker.app" to ThreatAppCategory.SUSPICIOUS_ACCESSIBILITY,
            "com.tapjacker" to ThreatAppCategory.SUSPICIOUS_ACCESSIBILITY
        )

        /** Dual-use tools that can be legitimate but also misused. */
        private val KNOWN_DUAL_USE = mapOf(
            "com.termux" to ThreatAppCategory.DUAL_USE_TOOL,
            "org.proxydroid" to ThreatAppCategory.DUAL_USE_TOOL,
            "com.lucky.patcher" to ThreatAppCategory.DUAL_USE_TOOL,
            "com.chelpus.lackypatch" to ThreatAppCategory.DUAL_USE_TOOL,
            "com.gameguardian" to ThreatAppCategory.DUAL_USE_TOOL
        )
    }
}
