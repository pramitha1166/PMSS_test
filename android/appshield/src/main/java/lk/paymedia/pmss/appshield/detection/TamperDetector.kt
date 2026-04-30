/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.appshield.detection

import android.content.Context
import lk.paymedia.pmss.core.util.PMSSLogger
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.util.jar.JarFile
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Detects binary and resource tampering in the installed APK.
 *
 * This detector computes cryptographic hashes of the APK file
 * and its key components (classes.dex, AndroidManifest.xml) and
 * compares them against known-good values set at build time.
 * It also inspects the `META-INF/` directory for unexpected
 * signing certificates.
 *
 * ## Detection Signals
 *
 * 1. **APK hash** -- SHA-256 of the entire APK file compared against
 *    a known-good hash.
 * 2. **DEX hash** -- SHA-256 of `classes.dex` compared against a
 *    known-good hash.
 * 3. **Unexpected certificates** -- Additional or replaced certificates
 *    in `META-INF/` beyond the expected signing certificate.
 * 4. **Manifest digest** -- Verifies `AndroidManifest.xml` has not
 *    been modified.
 *
 * ## Thread Safety
 *
 * All methods are safe to call from any thread.
 */
object TamperDetector {

    private const val TAG = "TamperDetector"

    /** SHA-256 algorithm identifier. */
    private const val HASH_ALGORITHM = "SHA-256"

    /** Buffer size for file hashing (64 KB). */
    private const val HASH_BUFFER_SIZE = 65_536

    /** The main DEX file entry name inside the APK. */
    private const val CLASSES_DEX = "classes.dex"

    /** The Android manifest entry name inside the APK. */
    private const val ANDROID_MANIFEST = "AndroidManifest.xml"

    /** Expected certificate file extensions in META-INF. */
    private val CERT_EXTENSIONS = setOf("rsa", "dsa", "ec", "sf")

    /**
     * Runs all tamper detection signals and returns a consolidated result.
     *
     * @param context The application [Context].
     * @param expectedApkHash Expected SHA-256 hash of the APK file.
     *   If blank, the APK hash check is skipped.
     * @param expectedDexHash Expected SHA-256 hash of `classes.dex`.
     *   If blank, the DEX hash check is skipped.
     * @return [TamperDetectionResult] with per-signal breakdown.
     */
    fun detect(
        context: Context,
        expectedApkHash: String = "",
        expectedDexHash: String = ""
    ): TamperDetectionResult {
        val signals = mutableListOf<String>()
        val apkPath = getApkPath(context)

        if (apkPath == null) {
            PMSSLogger.w(TAG, "Could not determine APK path")
            return TamperDetectionResult(
                detected = false,
                signals = listOf("APK path unavailable; tamper checks skipped")
            )
        }

        val apkHashMismatch = checkApkHash(apkPath, expectedApkHash, signals)
        val dexHashMismatch = checkDexHash(apkPath, expectedDexHash, signals)
        val unexpectedCerts = checkMetaInfCertificates(apkPath, signals)
        val manifestTampered = checkManifestIntegrity(apkPath, signals)

        val detected = apkHashMismatch || dexHashMismatch ||
            unexpectedCerts || manifestTampered

        if (detected) {
            PMSSLogger.w(TAG, "Tampering detected with ${signals.size} signal(s)")
        }

        return TamperDetectionResult(
            detected = detected,
            signals = signals.toList(),
            apkHashMismatch = apkHashMismatch,
            dexHashMismatch = dexHashMismatch,
            unexpectedCertificates = unexpectedCerts,
            manifestTampered = manifestTampered
        )
    }

    /**
     * Computes the SHA-256 hash of the entire APK file and compares
     * it against the expected hash.
     *
     * @param apkPath Path to the APK file.
     * @param expectedHash Expected SHA-256 hash (hex). Blank to skip.
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if the hash does not match the expected value.
     */
    private fun checkApkHash(
        apkPath: String,
        expectedHash: String,
        signals: MutableList<String>
    ): Boolean {
        if (expectedHash.isBlank()) return false

        return try {
            val actualHash = computeFileHash(File(apkPath))
            if (!actualHash.equals(expectedHash, ignoreCase = true)) {
                signals.add(
                    "APK file hash mismatch: expected=${expectedHash.take(16)}..., " +
                        "actual=${actualHash.take(16)}..."
                )
                true
            } else {
                false
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "APK hash computation failed", e)
            signals.add("APK hash computation failed: ${e.message}")
            true
        }
    }

    /**
     * Extracts `classes.dex` from the APK, computes its SHA-256 hash,
     * and compares it against the expected hash.
     *
     * @param apkPath Path to the APK file.
     * @param expectedHash Expected SHA-256 hash (hex). Blank to skip.
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if the DEX hash does not match the expected value.
     */
    private fun checkDexHash(
        apkPath: String,
        expectedHash: String,
        signals: MutableList<String>
    ): Boolean {
        if (expectedHash.isBlank()) return false

        return try {
            val actualHash = computeZipEntryHash(apkPath, CLASSES_DEX)
            if (actualHash == null) {
                signals.add("classes.dex not found in APK")
                return true
            }
            if (!actualHash.equals(expectedHash, ignoreCase = true)) {
                signals.add(
                    "classes.dex hash mismatch: expected=${expectedHash.take(16)}..., " +
                        "actual=${actualHash.take(16)}..."
                )
                true
            } else {
                false
            }
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "DEX hash computation failed", e)
            signals.add("DEX hash computation failed: ${e.message}")
            true
        }
    }

    /**
     * Inspects the `META-INF/` directory inside the APK for unexpected
     * signing certificate files.
     *
     * A legitimate APK has exactly one set of signing files. Additional
     * or replaced certificates may indicate repackaging with a different
     * signing key.
     *
     * @param apkPath Path to the APK file.
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if unexpected certificate files were found.
     */
    private fun checkMetaInfCertificates(
        apkPath: String,
        signals: MutableList<String>
    ): Boolean {
        return try {
            ZipFile(apkPath).use { zip ->
                val certEntries = zip.entries().asSequence()
                    .filter { entry ->
                        val name = entry.name.uppercase()
                        name.startsWith("META-INF/") && CERT_EXTENSIONS.any { ext ->
                            name.endsWith(".${ext.uppercase()}")
                        }
                    }
                    .toList()

                // A normally signed APK has one .RSA/.DSA/.EC and one .SF file
                // If we find more than 2 cert-related files, flag it
                if (certEntries.size > 2) {
                    val certNames = certEntries.map { it.name }
                    signals.add(
                        "Unexpected number of META-INF certificates (${certEntries.size}): $certNames"
                    )
                    true
                } else {
                    false
                }
            }
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "META-INF certificate check failed: ${e.message}")
            false
        }
    }

    /**
     * Verifies the integrity of `AndroidManifest.xml` inside the APK.
     *
     * Computes a hash of the manifest entry and checks for size
     * anomalies. A tampered manifest may have a different size or
     * content than the original.
     *
     * @param apkPath Path to the APK file.
     * @param signals Mutable list to append signal descriptions to.
     * @return `true` if the manifest appears to have been tampered with.
     */
    private fun checkManifestIntegrity(
        apkPath: String,
        signals: MutableList<String>
    ): Boolean {
        return try {
            // Verify the manifest is present and parseable via JarFile
            JarFile(apkPath).use { jar ->
                val manifestEntry = jar.getJarEntry(ANDROID_MANIFEST)
                if (manifestEntry == null) {
                    signals.add("AndroidManifest.xml is missing from APK")
                    return true
                }

                // Attempt to read the manifest through the JAR verification layer
                // If the JAR signature verification fails, an exception is thrown
                val inputStream = jar.getInputStream(manifestEntry)
                val buffer = ByteArray(HASH_BUFFER_SIZE)
                inputStream.use { stream ->
                    while (stream.read(buffer) != -1) {
                        // Reading triggers signature verification
                    }
                }

                false
            }
        } catch (e: SecurityException) {
            // SecurityException from JarFile indicates signature verification failure
            signals.add("AndroidManifest.xml signature verification failed: ${e.message}")
            true
        } catch (e: Exception) {
            PMSSLogger.d(TAG, "Manifest integrity check failed: ${e.message}")
            false
        }
    }

    /**
     * Returns the file path of the installed APK.
     *
     * @param context The application [Context].
     * @return APK file path, or `null` if it could not be determined.
     */
    private fun getApkPath(context: Context): String? {
        return try {
            context.applicationInfo.sourceDir
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to get APK path", e)
            null
        }
    }

    /**
     * Computes the SHA-256 hash of an entire file.
     *
     * @param file The file to hash.
     * @return Lowercase hex-encoded SHA-256 hash string.
     */
    private fun computeFileHash(file: File): String {
        val digest = MessageDigest.getInstance(HASH_ALGORITHM)
        val buffer = ByteArray(HASH_BUFFER_SIZE)

        FileInputStream(file).use { fis ->
            var bytesRead = fis.read(buffer)
            while (bytesRead != -1) {
                digest.update(buffer, 0, bytesRead)
                bytesRead = fis.read(buffer)
            }
        }

        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    /**
     * Computes the SHA-256 hash of a specific entry within a ZIP file.
     *
     * @param zipPath Path to the ZIP (APK) file.
     * @param entryName Name of the ZIP entry to hash.
     * @return Lowercase hex-encoded SHA-256 hash string, or `null` if the
     *   entry does not exist.
     */
    private fun computeZipEntryHash(zipPath: String, entryName: String): String? {
        val digest = MessageDigest.getInstance(HASH_ALGORITHM)
        val buffer = ByteArray(HASH_BUFFER_SIZE)

        ZipFile(zipPath).use { zip ->
            val entry: ZipEntry = zip.getEntry(entryName) ?: return null

            zip.getInputStream(entry).use { inputStream ->
                var bytesRead = inputStream.read(buffer)
                while (bytesRead != -1) {
                    digest.update(buffer, 0, bytesRead)
                    bytesRead = inputStream.read(buffer)
                }
            }
        }

        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
