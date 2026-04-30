/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.detection

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import lk.paymedia.pmss.core.util.PMSSLogger
import lk.paymedia.pmss.ratshield.db.RATSignature
import lk.paymedia.pmss.ratshield.db.RATSignatureDatabase
import java.security.MessageDigest

/**
 * Result of a known-RAT detection scan.
 *
 * @property detected Whether one or more known RATs were detected.
 * @property matches List of matched [RATMatch] entries describing
 *   each detection with the package name and matched signature.
 */
data class KnownRATDetectionResult(
    val detected: Boolean,
    val matches: List<RATMatch>
) {
    companion object {
        /** Result indicating no known RATs were detected. */
        val CLEAN = KnownRATDetectionResult(detected = false, matches = emptyList())
    }
}

/**
 * A single known-RAT match result.
 *
 * @property packageName The package name of the installed application
 *   that matched a RAT signature.
 * @property ratFamilyName The name of the matched RAT family
 *   (e.g. "SpyNote", "Cerberus").
 * @property matchType How the match was made: "package_pattern",
 *   "cert_hash", or "combined".
 */
data class RATMatch(
    val packageName: String,
    val ratFamilyName: String,
    val matchType: String
)

/**
 * Detects known RAT families by matching installed packages against the
 * local [RATSignatureDatabase].
 *
 * ## Detection Strategy
 *
 * 1. Enumerate all installed packages via [PackageManager].
 * 2. For each package, compute the SHA-256 hash of the concatenation
 *    of package name and signing certificate (if available).
 * 3. Query the signature database by package name pattern and cert hash.
 * 4. Return all matches in a [KnownRATDetectionResult].
 *
 * ## Thread Safety
 *
 * The scan methods are thread-safe and may be called from any coroutine
 * context. The [PackageManager] queries run on the calling thread and
 * should therefore be dispatched to an I/O dispatcher.
 *
 * @param signatureDatabase The [RATSignatureDatabase] to query against.
 */
class KnownRATDetector(
    private val signatureDatabase: RATSignatureDatabase
) {

    /**
     * Scans all installed packages for known RAT signatures.
     *
     * @param context The application [Context].
     * @return A [KnownRATDetectionResult] with all matches.
     */
    fun scan(context: Context): KnownRATDetectionResult {
        val packageManager = context.packageManager
        val matches = mutableListOf<RATMatch>()

        try {
            val installedPackages = when {
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU -> {
                    packageManager.getInstalledPackages(
                        PackageManager.PackageInfoFlags.of(
                            PackageManager.GET_SIGNING_CERTIFICATES.toLong()
                        )
                    )
                }
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.P -> {
                    @Suppress("DEPRECATION")
                    packageManager.getInstalledPackages(PackageManager.GET_SIGNING_CERTIFICATES)
                }
                else -> {
                    @Suppress("DEPRECATION")
                    packageManager.getInstalledPackages(PackageManager.GET_SIGNATURES)
                }
            }

            for (packageInfo in installedPackages) {
                val packageName = packageInfo.packageName ?: continue
                val certHash = extractCertHash(packageInfo)

                val signature = signatureDatabase.isKnownRAT(packageName, certHash)
                if (signature != null) {
                    val matchType = determineMatchType(
                        packageName,
                        certHash,
                        signature
                    )
                    matches.add(
                        RATMatch(
                            packageName = packageName,
                            ratFamilyName = signature.familyName,
                            matchType = matchType
                        )
                    )
                    PMSSLogger.w(
                        TAG,
                        "Known RAT detected: ${signature.familyName} " +
                            "(package: $packageName, match: $matchType)"
                    )
                }
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Error scanning installed packages", e)
        }

        return if (matches.isNotEmpty()) {
            KnownRATDetectionResult(detected = true, matches = matches)
        } else {
            KnownRATDetectionResult.CLEAN
        }
    }

    /**
     * Checks a single package against the signature database.
     *
     * @param packageName The package name to check.
     * @param certHash Optional SHA-256 certificate hash (lowercase hex).
     * @return The matching [RATSignature], or `null` if not a known RAT.
     */
    fun checkPackage(packageName: String, certHash: String? = null): RATSignature? {
        return signatureDatabase.isKnownRAT(packageName, certHash)
    }

    /**
     * Extracts the SHA-256 hash of the first signing certificate from
     * a package. Returns `null` if no certificate is available.
     *
     * On API 28+ uses [PackageInfo.signingInfo] for v2/v3 signature
     * scheme support. On older APIs, falls back to the deprecated
     * [PackageInfo.signatures] field.
     */
    private fun extractCertHash(
        packageInfo: android.content.pm.PackageInfo
    ): String? {
        return try {
            val certBytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val signingInfo = packageInfo.signingInfo ?: return null
                val signatures = if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo.signingCertificateHistory
                }
                if (signatures.isNullOrEmpty()) return null
                signatures[0].toByteArray()
            } else {
                @Suppress("DEPRECATION")
                val signatures = packageInfo.signatures
                if (signatures.isNullOrEmpty()) return null
                signatures[0].toByteArray()
            }

            if (certBytes == null) return null

            val digest = MessageDigest.getInstance("SHA-256")
            val hashBytes = digest.digest(certBytes)
            hashBytes.joinToString("") { "%02x".format(it) }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Could not extract cert hash for ${packageInfo.packageName}")
            null
        }
    }

    /**
     * Determines how the match was established.
     */
    private fun determineMatchType(
        packageName: String,
        certHash: String?,
        signature: RATSignature
    ): String {
        val packageMatch = signatureDatabase.findByPackageName(packageName) != null
        val certMatch = certHash != null && signatureDatabase.findByCertHash(certHash) != null

        return when {
            packageMatch && certMatch -> "combined"
            certMatch -> "cert_hash"
            else -> "package_pattern"
        }
    }

    companion object {
        private const val TAG = "KnownRATDetector"
    }
}
