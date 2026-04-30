/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.detection

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityManager
import lk.paymedia.pmss.core.util.PMSSLogger
import lk.paymedia.pmss.ratshield.db.RATSignatureDatabase

/**
 * Result of accessibility-based RAT detection.
 *
 * @property detected Whether suspicious accessibility services
 *   indicative of RAT activity were found.
 * @property suspiciousServices List of [SuspiciousAccessibilityService]
 *   entries describing each flagged service.
 */
data class AccessibilityRATResult(
    val detected: Boolean,
    val suspiciousServices: List<SuspiciousAccessibilityService>
) {
    companion object {
        /** Result indicating no suspicious accessibility services. */
        val CLEAN = AccessibilityRATResult(detected = false, suspiciousServices = emptyList())
    }
}

/**
 * Description of a suspicious accessibility service.
 *
 * @property packageName Package hosting the accessibility service.
 * @property serviceId Fully-qualified service class name.
 * @property reasons Human-readable reasons the service was flagged.
 * @property isKnownRAT Whether the service belongs to a known RAT family.
 * @property ratFamilyName Name of the matched RAT family, if known.
 */
data class SuspiciousAccessibilityService(
    val packageName: String,
    val serviceId: String,
    val reasons: List<String>,
    val isKnownRAT: Boolean = false,
    val ratFamilyName: String? = null
)

/**
 * Detects RAT-specific accessibility service abuse.
 *
 * RATs frequently use Android Accessibility Services as their primary
 * persistence and control mechanism. This guard inspects enabled
 * accessibility services for behavioural patterns commonly associated
 * with RAT activity.
 *
 * ## Detection Signals
 *
 * - Services with auto-restart on crash (`FLAG_INCLUDE_NOT_IMPORTANT_VIEWS`)
 * - Services holding both `BIND_ACCESSIBILITY_SERVICE` and `RECEIVE_SMS`
 *   permissions (a common RAT combination)
 * - Services performing touch injection (`FLAG_REQUEST_TOUCH_EXPLORATION_MODE`)
 * - Services whose package appears in the [RATSignatureDatabase]
 * - Services that request all event types (broad monitoring surface)
 *
 * @param signatureDatabase The [RATSignatureDatabase] for cross-referencing.
 * @param trustedPackages Optional set of package names that should be
 *   skipped even if they have suspicious signals (e.g. known safe
 *   accessibility services like password managers, TalkBack, etc.).
 */
class AccessibilityRATGuard(
    private val signatureDatabase: RATSignatureDatabase,
    private val trustedPackages: Set<String> = DEFAULT_TRUSTED_PACKAGES
) {

    /**
     * Scans currently enabled accessibility services for RAT indicators.
     *
     * Only flags services that either:
     * - Match a known RAT family in the signature database, OR
     * - Have **2 or more** suspicious signals AND are not a system
     *   app or trusted package.
     *
     * Single signals (like FLAG_INCLUDE_NOT_IMPORTANT_VIEWS or
     * all-event monitoring) are very common in legitimate apps
     * (password managers, screen readers) and are not sufficient
     * on their own to indicate RAT activity.
     *
     * @param context The application [Context].
     * @return An [AccessibilityRATResult] with all flagged services.
     */
    fun scan(context: Context): AccessibilityRATResult {
        val accessibilityManager = context.getSystemService(Context.ACCESSIBILITY_SERVICE)
            as? AccessibilityManager ?: return AccessibilityRATResult.CLEAN

        val enabledServices = try {
            accessibilityManager.getEnabledAccessibilityServiceList(
                AccessibilityServiceInfo.FEEDBACK_ALL_MASK
            )
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to query accessibility services", e)
            return AccessibilityRATResult.CLEAN
        }

        if (enabledServices.isNullOrEmpty()) {
            return AccessibilityRATResult.CLEAN
        }

        val suspiciousServices = mutableListOf<SuspiciousAccessibilityService>()
        val packageManager = context.packageManager

        for (serviceInfo in enabledServices) {
            val reasons = mutableListOf<String>()
            val resolvedInfo = serviceInfo.resolveInfo ?: continue
            val componentInfo = resolvedInfo.serviceInfo ?: continue
            val packageName = componentInfo.packageName ?: continue
            val serviceId = componentInfo.name ?: continue

            // Skip the host app's own accessibility services
            if (packageName == context.packageName) continue

            // Skip system apps (pre-installed on the device)
            if (isSystemApp(packageManager, packageName)) continue

            // Skip trusted packages (password managers, screen readers, etc.)
            if (trustedPackages.contains(packageName)) {
                PMSSLogger.d(TAG, "Skipping trusted accessibility service: $packageName")
                continue
            }

            // Check against known RAT database
            val ratSignature = signatureDatabase.findByPackageName(packageName)
            val isKnownRAT = ratSignature != null
            if (isKnownRAT) {
                reasons.add("Package matches known RAT family: ${ratSignature?.familyName}")
            }

            // Check for dangerous permission combinations (strong signal)
            if (hasDangerousPermissionCombo(packageManager, packageName)) {
                reasons.add(
                    "Holds dangerous permission combination: " +
                        "BIND_ACCESSIBILITY_SERVICE + RECEIVE_SMS"
                )
            }

            // Check for touch injection capability (moderate signal)
            if (serviceInfo.flags and
                AccessibilityServiceInfo.FLAG_REQUEST_TOUCH_EXPLORATION_MODE != 0
            ) {
                reasons.add("Requests touch exploration mode (touch injection capability)")
            }

            // Check for retrieve-window-content capability (moderate signal)
            if (serviceInfo.flags and
                AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS != 0
            ) {
                reasons.add("Can retrieve content from interactive windows")
            }

            // Check for request-fingerprint-gestures (API 26+) (moderate signal)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                serviceInfo.flags and
                AccessibilityServiceInfo.FLAG_REQUEST_FINGERPRINT_GESTURES != 0
            ) {
                reasons.add("Requests fingerprint gesture interception")
            }

            // Weak signals (common in legitimate apps):
            // Only recorded as reasons but do NOT count toward the threshold
            // on their own. They are informational.
            val weakReasons = mutableListOf<String>()

            if (serviceInfo.eventTypes == AccessibilityEvent.TYPES_ALL_MASK) {
                weakReasons.add("Monitors all accessibility event types")
            }

            if (serviceInfo.flags and
                AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS != 0
            ) {
                weakReasons.add("Requests access to non-important views (broad view tree access)")
            }

            // Decision: flag if known RAT (immediate), or if 2+ strong/moderate signals
            val shouldFlag = isKnownRAT || reasons.size >= SIGNAL_THRESHOLD

            if (shouldFlag) {
                // Include weak reasons for completeness in the report
                val allReasons = reasons + weakReasons
                suspiciousServices.add(
                    SuspiciousAccessibilityService(
                        packageName = packageName,
                        serviceId = serviceId,
                        reasons = allReasons,
                        isKnownRAT = isKnownRAT,
                        ratFamilyName = ratSignature?.familyName
                    )
                )
                PMSSLogger.w(
                    TAG,
                    "Suspicious accessibility service: $packageName/$serviceId " +
                        "(${allReasons.size} signals)"
                )
            }
        }

        return if (suspiciousServices.isNotEmpty()) {
            AccessibilityRATResult(detected = true, suspiciousServices = suspiciousServices)
        } else {
            AccessibilityRATResult.CLEAN
        }
    }

    /**
     * Checks whether the given package holds both BIND_ACCESSIBILITY_SERVICE
     * and RECEIVE_SMS permissions, a combination frequently abused by RATs
     * for credential interception.
     */
    private fun hasDangerousPermissionCombo(
        packageManager: PackageManager,
        packageName: String
    ): Boolean {
        return try {
            val packageInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
            }

            val permissions = packageInfo.requestedPermissions ?: return false
            val hasBindAccessibility = permissions.any {
                it == "android.permission.BIND_ACCESSIBILITY_SERVICE"
            }
            val hasReceiveSms = permissions.any {
                it == "android.permission.RECEIVE_SMS"
            }
            hasBindAccessibility && hasReceiveSms
        } catch (e: PackageManager.NameNotFoundException) {
            false
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Error checking permissions for $packageName")
            false
        }
    }

    /**
     * Checks whether a package is a system app (pre-installed).
     */
    private fun isSystemApp(
        packageManager: PackageManager,
        packageName: String
    ): Boolean {
        return try {
            val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getApplicationInfo(
                    packageName,
                    PackageManager.ApplicationInfoFlags.of(0)
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getApplicationInfo(packageName, 0)
            }
            (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        } catch (e: PackageManager.NameNotFoundException) {
            false
        }
    }

    companion object {
        private const val TAG = "AccessibilityRATGuard"

        /**
         * Minimum number of strong/moderate signals required to flag
         * a non-RAT accessibility service. Known RATs are always flagged.
         */
        private const val SIGNAL_THRESHOLD = 2

        /**
         * Default set of trusted accessibility service packages.
         * Includes well-known accessibility tools, password managers,
         * and productivity apps that legitimately use accessibility APIs.
         */
        val DEFAULT_TRUSTED_PACKAGES: Set<String> = setOf(
            // Google / AOSP accessibility
            "com.google.android.marvin.talkback",
            "com.google.android.accessibility.switchaccess",
            "com.google.android.accessibility.soundamplifier",
            "com.google.android.accessibility.voiceaccess",
            "com.google.android.apps.accessibility.voiceaccess",
            "com.android.talkback",
            // Samsung accessibility
            "com.samsung.accessibility",
            "com.samsung.android.accessibility.talkback",
            "com.samsung.android.visionars",
            // Password managers
            "com.onepassword.android",
            "com.agilebits.onepassword",
            "com.lastpass.lpandroid",
            "com.x8bit.bitwarden",
            "keepass2android.keepass2android",
            "com.keepassdroid",
            "com.kunzisoft.keepass.free",
            "com.dashlane",
            "com.enpass.android",
            "com.nordpass.android.app.password.manager",
            // Legitimate automation / productivity
            "com.microsoft.launcher",
            "com.teslacoilsw.launcher",
            "com.niagara.launcher"
        )
    }
}
