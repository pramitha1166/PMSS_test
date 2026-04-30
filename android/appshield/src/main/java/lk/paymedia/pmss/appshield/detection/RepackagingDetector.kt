/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield.detection

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import lk.paymedia.pmss.core.util.PMSSLogger
import java.security.MessageDigest

/**
 * Detects APK repackaging by validating the signing certificate,
 * package name, and installer source.
 *
 * Repackaging is a common attack where an attacker extracts an APK,
 * modifies it (injecting malware, removing security checks, etc.),
 * re-signs it with their own certificate, and redistributes it.
 * This detector verifies that the app's signing certificate matches
 * a known-good (pinned) hash set at build time.
 *
 * ## Detection Signals
 *
 * 1. **Certificate hash** -- Computes SHA-256 of the APK signing
 *    certificate and compares against a pinned hash.
 * 2. **Package name** -- Verifies the runtime package name matches
 *    the expected value.
 * 3. **Installer package** -- Checks whether the app was installed
 *    from Google Play (`com.android.vending`), Samsung Galaxy Store,
 *    or another trusted source.
 *
 * ## Thread Safety
 *
 * All methods are safe to call from any thread.
 */
object RepackagingDetector {

    private const val TAG = "RepackagingDetector"

    /** Google Play Store installer package name. */
    private const val PLAY_STORE_INSTALLER = "com.android.vending"

    /** Samsung Galaxy Store installer package name. */
    private const val GALAXY_STORE_INSTALLER = "com.sec.android.app.samsungapps"

    /** Huawei AppGallery installer package name. */
    private const val HUAWEI_INSTALLER = "com.huawei.appmarket"

    /** SHA-256 algorithm identifier. */
    private const val HASH_ALGORITHM = "SHA-256"

    /** Set of trusted installer package names. */
    private val TRUSTED_INSTALLERS = setOf(
        PLAY_STORE_INSTALLER,
        GALAXY_STORE_INSTALLER,
        HUAWEI_INSTALLER
    )

    /**
     * Runs all repackaging detection signals and returns a consolidated result.
     *
     * @param context The application [Context].
     * @param pinnedCertHash Expected SHA-256 hash of the signing certificate.
     *   If blank, the certificate check is skipped but other checks still run.
     * @param expectedPackageName Expected package name. If `null`, the package
     *   name check is skipped.
     * @return [RepackagingDetectionResult] with per-signal breakdown.
     */
    fun detect(
        context: Context,
        pinnedCertHash: String = "",
        expectedPackageName: String? = null
    ): RepackagingDetectionResult {
        val signals = mutableListOf<String>()

        val actualCertHash = getSigningCertHash(context)
        val signatureMismatch = checkSignature(actualCertHash, pinnedCertHash, signals)
        val packageMismatch = checkPackageName(context, expectedPackageName, signals)
        val installerMismatch = checkInstaller(context, signals)

        val detected = signatureMismatch || packageMismatch

        if (detected) {
            PMSSLogger.w(TAG, "Repackaging detected with ${signals.size} signal(s)")
        }

        return RepackagingDetectionResult(
            detected = detected,
            signals = signals.toList(),
            signatureMismatch = signatureMismatch,
            packageNameMismatch = packageMismatch,
            installerMismatch = installerMismatch,
            actualCertHash = actualCertHash
        )
    }

    /**
     * Retrieves the SHA-256 hash of the APK's primary signing certificate.
     *
     * Uses [PackageManager.GET_SIGNING_CERTIFICATES] on API 28+ for
     * certificate lineage support, falling back to the deprecated
     * [PackageManager.GET_SIGNATURES] on older API levels.
     *
     * @param context The application [Context].
     * @return Lowercase hex SHA-256 hash of the signing certificate,
     *   or an empty string if the hash could not be computed.
     */
    @Suppress("DEPRECATION")
    fun getSigningCertHash(context: Context): String {
        return try {
            val certBytes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val signingInfo = context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES
                ).signingInfo

                val signers = if (signingInfo?.hasMultipleSigners() == true) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo?.signingCertificateHistory
                }

                signers?.firstOrNull()?.toByteArray()
            } else {
                val signatures = context.packageManager.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNATURES
                ).signatures

                signatures?.firstOrNull()?.toByteArray()
            }

            if (certBytes == null) {
                PMSSLogger.w(TAG, "No signing certificate found")
                return ""
            }

            sha256Hex(certBytes)
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to retrieve signing certificate", e)
            ""
        }
    }

    /**
     * Compares the actual signing certificate hash against the pinned hash.
     *
     * @param actualHash The computed certificate hash.
     * @param pinnedHash The expected (pinned) certificate hash.
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if the hashes do not match (and both are non-blank).
     */
    private fun checkSignature(
        actualHash: String,
        pinnedHash: String,
        signals: MutableList<String>
    ): Boolean {
        if (pinnedHash.isBlank()) {
            // No pinned hash configured -- skip this check
            return false
        }
        if (actualHash.isBlank()) {
            signals.add("Could not compute signing certificate hash")
            return true
        }
        if (!actualHash.equals(pinnedHash, ignoreCase = true)) {
            signals.add(
                "Signing certificate mismatch: expected=${pinnedHash.take(16)}..., " +
                    "actual=${actualHash.take(16)}..."
            )
            return true
        }
        return false
    }

    /**
     * Verifies the runtime package name matches the expected value.
     *
     * @param context The application [Context].
     * @param expectedPackageName The expected package name.
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if the package names do not match.
     */
    private fun checkPackageName(
        context: Context,
        expectedPackageName: String?,
        signals: MutableList<String>
    ): Boolean {
        if (expectedPackageName == null) return false

        val actualPackage = context.packageName
        if (actualPackage != expectedPackageName) {
            signals.add(
                "Package name mismatch: expected=$expectedPackageName, actual=$actualPackage"
            )
            return true
        }
        return false
    }

    /**
     * Checks whether the app was installed from a trusted app store.
     *
     * A non-store installation (sideloading) is not necessarily a
     * repackaging attack, but it is a contributing signal. This
     * result is reported in the [RepackagingDetectionResult] but
     * does not on its own trigger detection.
     *
     * @param context The application [Context].
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if the installer is not a trusted store.
     */
    private fun checkInstaller(
        context: Context,
        signals: MutableList<String>
    ): Boolean {
        return try {
            val installer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                context.packageManager
                    .getInstallSourceInfo(context.packageName)
                    .installingPackageName
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getInstallerPackageName(context.packageName)
            }

            if (installer == null || installer !in TRUSTED_INSTALLERS) {
                signals.add(
                    "App not installed from trusted store (installer=${installer ?: "unknown"})"
                )
                true
            } else {
                false
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Installer check failed: ${e.message}")
            signals.add("Unable to determine app installer source")
            true
        }
    }

    /**
     * Computes the SHA-256 hash of the given byte array.
     *
     * @param bytes Input data.
     * @return Lowercase hex-encoded SHA-256 hash string.
     */
    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance(HASH_ALGORITHM)
        val hashBytes = digest.digest(bytes)
        return hashBytes.joinToString("") { "%02x".format(it) }
    }
}
