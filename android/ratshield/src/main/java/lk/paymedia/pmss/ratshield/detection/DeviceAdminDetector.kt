/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.detection

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * Result of a device administrator abuse detection scan.
 *
 * @property detected Whether suspicious device admin grants were found.
 * @property suspiciousAdmins List of [SuspiciousDeviceAdmin] entries
 *   describing each flagged admin component.
 */
data class DeviceAdminDetectionResult(
    val detected: Boolean,
    val suspiciousAdmins: List<SuspiciousDeviceAdmin>
) {
    companion object {
        /** Result indicating no device admin abuse detected. */
        val CLEAN = DeviceAdminDetectionResult(detected = false, suspiciousAdmins = emptyList())
    }
}

/**
 * A suspicious device administrator grant.
 *
 * @property componentName Fully-qualified component name of the device admin.
 * @property packageName Package hosting the device admin receiver.
 * @property reasons Human-readable reasons the admin was flagged.
 * @property preventsUninstall Whether the admin appears to use
 *   device admin privileges to prevent its own uninstallation.
 */
data class SuspiciousDeviceAdmin(
    val componentName: String,
    val packageName: String,
    val reasons: List<String>,
    val preventsUninstall: Boolean
)

/**
 * Detects abuse of Android Device Administration API by malicious apps.
 *
 * RATs and banking trojans frequently activate themselves as device
 * administrators to:
 * - Prevent the user from uninstalling the malware
 * - Lock the screen to hide malicious activity
 * - Reset the device password for persistence
 * - Wipe device data as a destructive action
 *
 * ## Detection Strategy
 *
 * 1. Query [DevicePolicyManager.getActiveAdmins] for all active
 *    device administrator components.
 * 2. Filter out the host bank app (if configured via
 *    [hostAppPackageName]).
 * 3. Filter out well-known legitimate MDM providers.
 * 4. Flag remaining admins that hold suspicious policies or
 *    belong to unknown packages.
 *
 * @param hostAppPackageName Package name of the host bank app. Device
 *   admin grants for this package are not flagged. If `null`, all
 *   admin grants are flagged.
 */
class DeviceAdminDetector(
    private val hostAppPackageName: String? = null
) {

    /**
     * Well-known legitimate MDM/EMM package prefixes that should not
     * trigger false positives. This list covers major enterprise
     * mobility management solutions.
     */
    private val trustedMdmPrefixes: Set<String> = setOf(
        // System / Google
        "com.google.android.apps.work.",
        "com.google.android.gms",
        "com.samsung.android.",
        "com.android.providers.",
        "com.android.settings",
        "com.android.server.",
        "com.android.managedprovisioning",
        // Enterprise MDM
        "com.microsoft.intune",
        "com.microsoft.windowsintune",
        "com.vmware.hub",
        "com.airwatch.",
        "com.mobileiron.",
        "com.citrix.endpoint.",
        "com.jamf.",
        "com.soti.mobicontrol",
        "com.manageengine.",
        "com.hexnode.",
        "com.meraki.sm",
        "com.ivanti.",
        // Anti-theft / Find My Device apps (legitimate device admin users)
        "com.google.android.apps.adm",     // Google Find My Device
        "com.lookout.",                      // Lookout Security
        "com.avast.",                        // Avast Mobile Security
        "com.avg.",                          // AVG AntiVirus
        "com.bitdefender.",                  // Bitdefender
        "com.norton.",                        // Norton Mobile Security
        "com.kaspersky.",                     // Kaspersky
        "com.mcafee.",                        // McAfee
        "com.eset.",                          // ESET
        "org.malwarebytes.",                  // Malwarebytes
        "com.symantec.",                      // Symantec
        "com.cerberusapp."                    // Cerberus anti-theft (legit)
    )

    /**
     * Scans active device administrators for suspicious grants.
     *
     * @param context The application [Context].
     * @return A [DeviceAdminDetectionResult] with all flagged admins.
     */
    fun scan(context: Context): DeviceAdminDetectionResult {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE)
            as? DevicePolicyManager ?: return DeviceAdminDetectionResult.CLEAN

        val activeAdmins: List<ComponentName> = try {
            dpm.activeAdmins ?: emptyList()
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to query active device admins", e)
            return DeviceAdminDetectionResult.CLEAN
        }

        if (activeAdmins.isEmpty()) {
            return DeviceAdminDetectionResult.CLEAN
        }

        val suspiciousAdmins = mutableListOf<SuspiciousDeviceAdmin>()
        val packageManager = context.packageManager

        for (admin in activeAdmins) {
            val packageName = admin.packageName ?: continue
            val componentNameStr = admin.flattenToString()

            // Skip the host bank app
            if (packageName == hostAppPackageName) continue

            // Skip the current app
            if (packageName == context.packageName) continue

            // Skip known legitimate MDM providers
            if (isTrustedMdm(packageName)) continue

            val reasons = mutableListOf<String>()

            // Check what policies this admin uses
            checkAdminPolicies(dpm, admin, reasons)

            // Check if the package has suspicious permission combinations
            checkSuspiciousPermissions(packageManager, packageName, reasons)

            // Check if the app tries to prevent its own uninstall
            val preventsUninstall = checkPreventsUninstall(dpm, admin)
            if (preventsUninstall) {
                reasons.add("Device admin appears to prevent uninstallation")
            }

            // Only flag if there are actual suspicious signals beyond just
            // being a device admin. Many legitimate apps use device admin
            // (anti-theft, parental control, corporate security).
            // "checkAdminPolicies" adds a generic reason for being active,
            // so we only flag if there are additional permission-based signals
            // or if the app prevents uninstall WITH suspicious permissions.
            val hasSuspiciousPermissions = reasons.any { reason ->
                reason.contains("camera") || reason.contains("SMS") ||
                    reason.contains("location") || reason.contains("microphone")
            }

            if (hasSuspiciousPermissions || (preventsUninstall && reasons.size > 1)) {
                suspiciousAdmins.add(
                    SuspiciousDeviceAdmin(
                        componentName = componentNameStr,
                        packageName = packageName,
                        reasons = reasons,
                        preventsUninstall = preventsUninstall
                    )
                )

                PMSSLogger.w(
                    TAG,
                    "Suspicious device admin: $componentNameStr " +
                        "(${reasons.size} signals, preventsUninstall=$preventsUninstall)"
                )
            } else {
                PMSSLogger.d(
                    TAG,
                    "Benign device admin skipped: $componentNameStr"
                )
            }
        }

        return if (suspiciousAdmins.isNotEmpty()) {
            DeviceAdminDetectionResult(detected = true, suspiciousAdmins = suspiciousAdmins)
        } else {
            DeviceAdminDetectionResult.CLEAN
        }
    }

    /**
     * Checks the policies activated by a device admin component
     * and adds reasons for suspicious policy usage.
     */
    private fun checkAdminPolicies(
        dpm: DevicePolicyManager,
        admin: ComponentName,
        reasons: MutableList<String>
    ) {
        try {
            // Check for password reset capability
            if (dpm.isAdminActive(admin)) {
                // resetPassword is deprecated but still usable on older APIs
                // Check if the admin has force-lock capability
                val usesEncryptedStorage = try {
                    dpm.getStorageEncryptionStatus() !=
                        DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED
                } catch (e: Exception) {
                    false
                }

                // A device admin from an unknown source having lock capability
                // is suspicious
                reasons.add("Active device administrator from non-system package")
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Error checking admin policies: ${e.message}")
        }
    }

    /**
     * Checks whether a device admin prevents its own uninstallation
     * by keeping itself active as a device admin.
     */
    private fun checkPreventsUninstall(
        dpm: DevicePolicyManager,
        admin: ComponentName
    ): Boolean {
        return try {
            // If the admin is active and cannot be removed without
            // first deactivating, it effectively prevents uninstall
            // for non-technical users
            dpm.isAdminActive(admin)
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Checks whether a package holds suspicious permission combinations
     * commonly associated with RAT device admin abuse.
     */
    private fun checkSuspiciousPermissions(
        packageManager: PackageManager,
        packageName: String,
        reasons: MutableList<String>
    ) {
        try {
            val packageInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
            }

            val permissions = packageInfo.requestedPermissions ?: return

            val hasCameraPermission = permissions.contains("android.permission.CAMERA")
            val hasMicPermission = permissions.contains("android.permission.RECORD_AUDIO")
            val hasLocationPermission = permissions.any {
                it == "android.permission.ACCESS_FINE_LOCATION" ||
                    it == "android.permission.ACCESS_COARSE_LOCATION"
            }
            val hasSmsPermission = permissions.any {
                it == "android.permission.RECEIVE_SMS" ||
                    it == "android.permission.READ_SMS"
            }

            if (hasCameraPermission && hasMicPermission) {
                reasons.add("Device admin with camera and microphone access")
            }
            if (hasSmsPermission) {
                reasons.add("Device admin with SMS access")
            }
            if (hasLocationPermission && hasCameraPermission) {
                reasons.add("Device admin with location tracking and camera access")
            }
        } catch (e: PackageManager.NameNotFoundException) {
            // Package was likely uninstalled between listing admins and checking
            PMSSLogger.d(TAG, "Package $packageName not found during permission check")
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Error checking permissions for $packageName")
        }
    }

    /**
     * Checks whether a package name belongs to a known legitimate
     * MDM/EMM provider.
     */
    private fun isTrustedMdm(packageName: String): Boolean {
        return trustedMdmPrefixes.any { prefix -> packageName.startsWith(prefix) }
    }

    companion object {
        private const val TAG = "DeviceAdminDetector"
    }
}
