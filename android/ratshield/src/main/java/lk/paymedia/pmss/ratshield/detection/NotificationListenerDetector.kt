/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.detection

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.provider.Settings
import lk.paymedia.pmss.core.util.PMSSLogger
import lk.paymedia.pmss.ratshield.db.RATSignatureDatabase

/**
 * Result of a notification listener abuse scan.
 *
 * @property detected Whether suspicious notification listeners were found.
 * @property suspiciousListeners Details of each suspicious listener.
 */
data class NotificationListenerResult(
    val detected: Boolean,
    val suspiciousListeners: List<SuspiciousListener>
)

/**
 * A notification listener service flagged as suspicious.
 *
 * @property packageName Package name of the app owning the listener.
 * @property serviceName Fully qualified component name of the listener service.
 * @property isKnownRAT Whether the package matches a known RAT signature.
 * @property reasons Human-readable reasons for flagging.
 */
data class SuspiciousListener(
    val packageName: String,
    val serviceName: String,
    val isKnownRAT: Boolean,
    val reasons: List<String>
)

/**
 * Detects suspicious notification listener services that may be
 * intercepting OTP/2FA notifications or banking alerts.
 *
 * Many banking trojans (SpyNote, Cerberus, Xenomorph) abuse the
 * `NotificationListenerService` API to silently read incoming
 * SMS verification codes and push notifications, enabling
 * account takeover without user awareness.
 *
 * ## Detection Strategy
 *
 * 1. Reads the system setting `enabled_notification_listeners` to
 *    enumerate all active notification listeners.
 * 2. Cross-references each listener's package against the RAT
 *    signature database.
 * 3. Flags recently installed apps with notification listener access
 *    that also hold suspicious permission combinations.
 *
 * ## Thread Safety
 *
 * This class is stateless and safe to call from any thread.
 *
 * @param signatureDatabase The RAT signature database for known RAT lookup.
 */
class NotificationListenerDetector(
    private val signatureDatabase: RATSignatureDatabase
) {

    /**
     * Scans for suspicious notification listener services.
     *
     * @param context The application [Context].
     * @return A [NotificationListenerResult] with detection details.
     */
    fun scan(context: Context): NotificationListenerResult {
        val suspiciousListeners = mutableListOf<SuspiciousListener>()

        val enabledListeners = getEnabledNotificationListeners(context)
        if (enabledListeners.isEmpty()) {
            PMSSLogger.d(TAG, "No notification listeners enabled")
            return NotificationListenerResult(detected = false, suspiciousListeners = emptyList())
        }

        PMSSLogger.d(TAG, "Found ${enabledListeners.size} enabled notification listeners")

        val ownPackage = context.packageName

        for (component in enabledListeners) {
            val packageName = component.packageName

            // Skip our own package and system packages
            if (packageName == ownPackage || isSystemPackage(packageName)) {
                continue
            }

            val reasons = mutableListOf<String>()
            var isKnownRAT = false

            // Check against RAT signature database
            val ratMatch = signatureDatabase.findByPackageName(packageName)
            if (ratMatch != null) {
                isKnownRAT = true
                reasons.add("Matches known RAT family: ${ratMatch.familyName}")
            }

            // Check for suspicious permission combinations
            val suspiciousPerms = checkSuspiciousPermissions(context, packageName)
            if (suspiciousPerms.isNotEmpty()) {
                reasons.add("Suspicious permissions: ${suspiciousPerms.joinToString(", ")}")
            }

            // Check if app was recently installed (within 7 days)
            if (isRecentlyInstalled(context, packageName)) {
                reasons.add("Recently installed app with notification listener access")
            }

            // Flag if known RAT or has 3+ suspicious permissions.
            // Threshold raised from 2 to 3 because many legitimate apps
            // (messaging, email) hold 2 of these permissions naturally.
            if (isKnownRAT || suspiciousPerms.size >= 3) {
                suspiciousListeners.add(
                    SuspiciousListener(
                        packageName = packageName,
                        serviceName = component.flattenToString(),
                        isKnownRAT = isKnownRAT,
                        reasons = reasons.toList()
                    )
                )
            }
        }

        val detected = suspiciousListeners.isNotEmpty()
        if (detected) {
            PMSSLogger.w(TAG, "Detected ${suspiciousListeners.size} suspicious notification listeners")
        }

        return NotificationListenerResult(
            detected = detected,
            suspiciousListeners = suspiciousListeners.toList()
        )
    }

    /**
     * Parses the `enabled_notification_listeners` system setting
     * to get all active notification listener components.
     */
    private fun getEnabledNotificationListeners(context: Context): List<ComponentName> {
        val flat = Settings.Secure.getString(
            context.contentResolver,
            "enabled_notification_listeners"
        ) ?: return emptyList()

        if (flat.isBlank()) return emptyList()

        return flat.split(":").mapNotNull { componentStr ->
            try {
                ComponentName.unflattenFromString(componentStr.trim())
            } catch (_: Exception) {
                null
            }
        }
    }

    /**
     * Checks whether a package holds permissions commonly abused by RATs
     * in combination with notification listener access.
     */
    private fun checkSuspiciousPermissions(context: Context, packageName: String): List<String> {
        val suspicious = mutableListOf<String>()
        val dangerousPerms = listOf(
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.RECORD_AUDIO",
            "android.permission.CAMERA",
            "android.permission.READ_CONTACTS"
        )

        try {
            @Suppress("DEPRECATION")
            val packageInfo = context.packageManager.getPackageInfo(
                packageName,
                PackageManager.GET_PERMISSIONS
            )
            val granted = packageInfo.requestedPermissions?.toSet() ?: emptySet()
            for (perm in dangerousPerms) {
                if (perm in granted) {
                    suspicious.add(perm.substringAfterLast("."))
                }
            }
        } catch (_: PackageManager.NameNotFoundException) {
            // Package not found
        }

        return suspicious
    }

    /**
     * Checks if an app was installed within the last 7 days.
     * Newly installed apps with notification listener access are
     * more suspicious than long-standing ones.
     */
    private fun isRecentlyInstalled(context: Context, packageName: String): Boolean {
        return try {
            @Suppress("DEPRECATION")
            val packageInfo = context.packageManager.getPackageInfo(packageName, 0)
            val installTime = packageInfo.firstInstallTime
            val sevenDaysMs = 7 * 24 * 60 * 60 * 1000L
            (System.currentTimeMillis() - installTime) < sevenDaysMs
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }
    }

    /**
     * Returns `true` if the package is a known system/manufacturer package.
     */
    private fun isSystemPackage(packageName: String): Boolean {
        val systemPrefixes = listOf(
            "android",
            "com.android.",
            "com.google.",
            "com.samsung.",
            "com.huawei.",
            "com.xiaomi.",
            "com.oppo.",
            "com.vivo.",
            "com.oneplus.",
            "com.sec.",
            "com.lge.",
            "com.motorola.",
            "com.sonymobile."
        )
        return systemPrefixes.any { packageName.startsWith(it) }
    }

    companion object {
        private const val TAG = "NotifListenerDetector"
    }
}
