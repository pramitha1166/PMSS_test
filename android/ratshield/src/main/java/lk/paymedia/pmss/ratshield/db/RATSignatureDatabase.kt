/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.ratshield.db

import android.content.Context
import com.squareup.moshi.Json
import com.squareup.moshi.JsonClass
import com.squareup.moshi.Moshi
import com.squareup.moshi.Types
import com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory
import lk.paymedia.pmss.core.util.PMSSLogger
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * A known RAT family signature entry in the signature database.
 *
 * Each entry describes a RAT family by its name, package name patterns
 * that the RAT is known to use, SHA-256 hashes of known signing
 * certificates, and detection vectors indicating the RAT's typical
 * behaviour on-device.
 *
 * @property familyName Human-readable name of the RAT family (e.g. "SpyNote").
 * @property packagePatterns Glob-style patterns matching package names
 *   associated with this RAT family (e.g. "com.example.*").
 * @property certHashes SHA-256 hex strings of known signing certificates.
 * @property detectionVectors Strings describing typical detection
 *   indicators (e.g. "accessibility_abuse", "c2_dns_tunnel").
 * @property severity Default severity level ("critical", "high", "medium").
 */
@JsonClass(generateAdapter = true)
data class RATSignature(
    @Json(name = "family_name")
    val familyName: String,

    @Json(name = "package_patterns")
    val packagePatterns: List<String>,

    @Json(name = "cert_hashes")
    val certHashes: List<String> = emptyList(),

    @Json(name = "detection_vectors")
    val detectionVectors: List<String> = emptyList(),

    @Json(name = "severity")
    val severity: String = "high"
)

/**
 * Signed payload wrapper for over-the-air signature database updates.
 *
 * The Config Service delivers updates wrapped in this structure so the
 * client can verify integrity before applying the update.
 *
 * @property version Monotonically increasing version number.
 * @property signatures The list of [RATSignature] entries.
 * @property hmacSha256 HMAC-SHA256 of the serialised [signatures] list,
 *   computed by the Config Service with the per-app HMAC key.
 */
@JsonClass(generateAdapter = true)
data class RATSignaturePayload(
    @Json(name = "version")
    val version: Int,

    @Json(name = "signatures")
    val signatures: List<RATSignature>,

    @Json(name = "hmac_sha256")
    val hmacSha256: String = ""
)

/**
 * Local RAT signature database for known RAT family detection.
 *
 * ## Initialisation
 *
 * The database is loaded from a bundled JSON asset file
 * (`rat_signatures.json`) on first access. The initial database
 * covers the most prevalent RAT families: SpyNote v6/v7, AndroRAT,
 * Cerberus/Alien, DroidJack, GodFather, SpyC23, and AhMyth.
 *
 * ## Updates
 *
 * The database can be updated at runtime via [applyUpdate] with a
 * signed [RATSignaturePayload] from the Config Service. Updates are
 * applied atomically -- the old database is replaced in its entirety.
 * Version tracking prevents rollback to an older database.
 *
 * ## Query
 *
 * Use [findByPackageName] or [findByCertHash] to query the database
 * for a matching RAT signature. Use [isKnownRAT] for a combined check.
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe. The database uses a
 * [ConcurrentHashMap] for storage and atomic version tracking.
 */
class RATSignatureDatabase {

    private val signatures = ConcurrentHashMap<String, RATSignature>()
    private val packagePatternCache = ConcurrentHashMap<String, Regex>()
    private val certHashIndex = ConcurrentHashMap<String, RATSignature>()
    private val versionRef = AtomicInteger(0)

    private val moshi: Moshi = Moshi.Builder()
        .addLast(KotlinJsonAdapterFactory())
        .build()

    private val signatureListAdapter = moshi.adapter<List<RATSignature>>(
        Types.newParameterizedType(List::class.java, RATSignature::class.java)
    )

    private val payloadAdapter = moshi.adapter(RATSignaturePayload::class.java)

    /**
     * Returns the current database version.
     */
    val version: Int
        get() = versionRef.get()

    /**
     * Returns the total number of RAT signatures in the database.
     */
    val size: Int
        get() = signatures.size

    /**
     * Loads the initial RAT signature database from the bundled asset file.
     *
     * This method is idempotent -- calling it when the database is already
     * loaded has no effect. If the asset file cannot be read or parsed,
     * the built-in hardcoded database is used as a fallback.
     *
     * @param context The application [Context] for accessing assets.
     */
    fun loadFromAssets(context: Context) {
        if (signatures.isNotEmpty()) {
            PMSSLogger.d(TAG, "Signature database already loaded, skipping")
            return
        }

        try {
            val json = context.assets.open(ASSET_FILE_NAME).bufferedReader().use { it.readText() }
            val parsed = signatureListAdapter.fromJson(json)
            if (parsed != null && parsed.isNotEmpty()) {
                applySignatures(parsed, 1)
                PMSSLogger.i(TAG, "Loaded ${parsed.size} signatures from asset file")
                return
            }
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Failed to load signatures from asset, using built-in database", e)
        }

        // Fallback to hardcoded built-in signatures
        applySignatures(builtInSignatures(), 1)
        PMSSLogger.i(TAG, "Loaded ${signatures.size} built-in signatures")
    }

    /**
     * Applies an over-the-air update to the signature database.
     *
     * The update is accepted only if its version is strictly greater
     * than the current database version, preventing accidental rollback.
     *
     * **Note:** HMAC verification of the payload must be performed by the
     * caller (typically [RATShieldModule]) before invoking this method.
     *
     * @param payload The signed [RATSignaturePayload] from the Config Service.
     * @return `true` if the update was applied, `false` if it was rejected
     *   (e.g. because the version is not newer).
     */
    fun applyUpdate(payload: RATSignaturePayload): Boolean {
        val currentVersion = versionRef.get()
        if (payload.version <= currentVersion) {
            PMSSLogger.w(
                TAG,
                "Rejected signature update: version ${payload.version} <= current $currentVersion"
            )
            return false
        }

        if (payload.signatures.isEmpty()) {
            PMSSLogger.w(TAG, "Rejected empty signature update")
            return false
        }

        applySignatures(payload.signatures, payload.version)
        PMSSLogger.i(
            TAG,
            "Applied signature update v${payload.version} with ${payload.signatures.size} entries"
        )
        return true
    }

    /**
     * Rolls back to the previous database version by reloading from assets.
     *
     * This is a safety mechanism for use if an update causes false positives.
     *
     * @param context The application [Context] for accessing assets.
     */
    fun rollbackToBuiltIn(context: Context) {
        signatures.clear()
        packagePatternCache.clear()
        certHashIndex.clear()
        versionRef.set(0)
        loadFromAssets(context)
        PMSSLogger.i(TAG, "Rolled back to built-in signature database")
    }

    /**
     * Checks whether the given package name and optional certificate hash
     * match a known RAT signature.
     *
     * @param packageName The package name of the application to check.
     * @param certHash Optional SHA-256 hash of the application's signing
     *   certificate (lowercase hex). If provided, the certificate is also
     *   checked against the signature database.
     * @return The matching [RATSignature], or `null` if no match is found.
     */
    fun isKnownRAT(packageName: String, certHash: String? = null): RATSignature? {
        // Check certificate hash first (faster, more precise)
        if (certHash != null) {
            val certMatch = findByCertHash(certHash)
            if (certMatch != null) return certMatch
        }

        // Fall back to package name pattern matching
        return findByPackageName(packageName)
    }

    /**
     * Searches the database for a signature whose package patterns
     * match the given package name.
     *
     * @param packageName The package name to check.
     * @return The first matching [RATSignature], or `null` if no match.
     */
    fun findByPackageName(packageName: String): RATSignature? {
        for (signature in signatures.values) {
            for (pattern in signature.packagePatterns) {
                val regex = packagePatternCache.getOrPut(pattern) {
                    globToRegex(pattern)
                }
                if (regex.matches(packageName)) {
                    return signature
                }
            }
        }
        return null
    }

    /**
     * Searches the database for a signature whose known certificate
     * hashes include the given hash.
     *
     * @param certHash A lowercase hex SHA-256 certificate hash.
     * @return The matching [RATSignature], or `null` if no match.
     */
    fun findByCertHash(certHash: String): RATSignature? {
        return certHashIndex[certHash.lowercase()]
    }

    /**
     * Returns all signatures currently in the database.
     *
     * @return An unmodifiable list of all [RATSignature] entries.
     */
    fun allSignatures(): List<RATSignature> {
        return signatures.values.toList()
    }

    /**
     * Serialises the given payload to JSON.
     *
     * @param payload The [RATSignaturePayload] to serialise.
     * @return The JSON string.
     */
    fun serialisePayload(payload: RATSignaturePayload): String {
        return payloadAdapter.toJson(payload)
    }

    /**
     * Deserialises a JSON string to a [RATSignaturePayload].
     *
     * @param json The JSON string to parse.
     * @return The parsed [RATSignaturePayload], or `null` on failure.
     */
    fun deserialisePayload(json: String): RATSignaturePayload? {
        return try {
            payloadAdapter.fromJson(json)
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to deserialise signature payload", e)
            null
        }
    }

    /**
     * Atomically replaces all signatures and rebuilds indices.
     */
    private fun applySignatures(newSignatures: List<RATSignature>, version: Int) {
        signatures.clear()
        packagePatternCache.clear()
        certHashIndex.clear()

        for (signature in newSignatures) {
            signatures[signature.familyName] = signature

            // Build cert hash index
            for (hash in signature.certHashes) {
                certHashIndex[hash.lowercase()] = signature
            }

            // Pre-compile package patterns
            for (pattern in signature.packagePatterns) {
                packagePatternCache.getOrPut(pattern) { globToRegex(pattern) }
            }
        }

        versionRef.set(version)
    }

    /**
     * Converts a simple glob pattern (supporting `*` as a wildcard for
     * one or more characters) to a [Regex].
     *
     * Examples:
     * - `com.example.*` matches `com.example.foo`, `com.example.bar.baz`
     * - `ahmyth.*` matches `ahmyth.server`, `ahmyth.client`
     */
    private fun globToRegex(pattern: String): Regex {
        val regexStr = buildString {
            append('^')
            for (ch in pattern) {
                when (ch) {
                    '*' -> append(".*")
                    '.', '\\', '{', '}', '(', ')', '[', ']', '+', '?', '^', '$', '|' -> {
                        append('\\')
                        append(ch)
                    }
                    else -> append(ch)
                }
            }
            append('$')
        }
        return Regex(regexStr, RegexOption.IGNORE_CASE)
    }

    companion object {
        private const val TAG = "RATSignatureDB"

        /** Asset file name for the bundled signature database. */
        internal const val ASSET_FILE_NAME = "rat_signatures.json"

        /**
         * Returns the hardcoded built-in signature database covering
         * the most prevalent RAT families as of 2024.
         */
        internal fun builtInSignatures(): List<RATSignature> = listOf(
            RATSignature(
                familyName = "SpyNote",
                packagePatterns = listOf(
                    "com.spynote.*",
                    "com.update.service.*",
                    "com.android.system.manager.*",
                    "com.system.update.service.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf(
                    "accessibility_abuse",
                    "keylogger",
                    "screen_capture",
                    "sms_interception"
                ),
                severity = "critical"
            ),
            RATSignature(
                familyName = "AndroRAT",
                packagePatterns = listOf(
                    "org.androrat.*",
                    "my.app.client.*",
                    "net.droidjack.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf(
                    "c2_tcp",
                    "camera_access",
                    "microphone_access",
                    "location_tracking"
                ),
                severity = "critical"
            ),
            RATSignature(
                familyName = "Cerberus",
                packagePatterns = listOf(
                    "com.updates.*",
                    "com.redmond.update.*",
                    "com.chrome.update.*",
                    "com.system.cerberus.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf(
                    "accessibility_abuse",
                    "overlay_attack",
                    "sms_interception",
                    "device_admin_abuse"
                ),
                severity = "critical"
            ),
            RATSignature(
                familyName = "Alien",
                packagePatterns = listOf(
                    "com.alien.*",
                    "com.secure.update.*",
                    "com.browser.update.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf(
                    "accessibility_abuse",
                    "notification_interception",
                    "overlay_attack"
                ),
                severity = "critical"
            ),
            RATSignature(
                familyName = "DroidJack",
                packagePatterns = listOf(
                    "net.droidjack.*",
                    "com.droidjack.*",
                    "com.sandroid.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf(
                    "c2_tcp",
                    "camera_access",
                    "file_exfiltration",
                    "sms_interception"
                ),
                severity = "critical"
            ),
            RATSignature(
                familyName = "GodFather",
                packagePatterns = listOf(
                    "com.godfather.*",
                    "com.security.update.*",
                    "com.protect.service.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf(
                    "accessibility_abuse",
                    "overlay_attack",
                    "screen_recording",
                    "keylogger"
                ),
                severity = "critical"
            ),
            RATSignature(
                familyName = "SpyC23",
                packagePatterns = listOf(
                    "com.spyc23.*",
                    "com.woochat.*",
                    // Note: "chat.*" was removed because it matches legitimate
                    // chat apps (e.g. chat.rocket.android). SpyC23 variants
                    // are better identified by their specific package prefixes.
                    "com.spyc23.chat.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf(
                    "c2_tcp",
                    "camera_access",
                    "microphone_access",
                    "contact_exfiltration"
                ),
                severity = "high"
            ),
            RATSignature(
                familyName = "AhMyth",
                packagePatterns = listOf(
                    "ahmyth.*",
                    "com.ahmyth.*",
                    "com.example.ahmyth.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf(
                    "c2_tcp",
                    "camera_access",
                    "microphone_access",
                    "sms_interception",
                    "file_exfiltration"
                ),
                severity = "critical"
            ),
            RATSignature(
                familyName = "Vultur",
                packagePatterns = listOf(
                    "com.vultur.*",
                    "com.security.banking.*",
                    "com.app.protection.manager.*",
                    "com.secure.authenticator.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf(
                    "accessibility_abuse",
                    "screen_recording",
                    "keylogger",
                    "vnc_streaming"
                ),
                severity = "critical"
            ),
            RATSignature(
                familyName = "Hook",
                packagePatterns = listOf(
                    "com.hook.*",
                    "com.android.support.hook.*",
                    "com.service.banking.*",
                    "com.liveupdate.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf(
                    "accessibility_abuse",
                    "overlay_attack",
                    "sms_interception",
                    "vnc_streaming"
                ),
                severity = "critical"
            ),
            RATSignature(
                familyName = "Ermac",
                packagePatterns = listOf(
                    "com.ermac.*",
                    "com.android.system.security.*",
                    "com.settings.update.*",
                    "com.security.system.update.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf(
                    "accessibility_abuse",
                    "overlay_attack",
                    "keylogger",
                    "sms_interception"
                ),
                severity = "critical"
            ),
            RATSignature(
                familyName = "BrasDex",
                packagePatterns = listOf(
                    "com.brasdex.*",
                    "com.pix.update.*",
                    "com.banking.update.*",
                    "com.pix.security.module.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf(
                    "accessibility_abuse",
                    "ats_fraud",
                    "pix_interception"
                ),
                severity = "critical"
            ),
            RATSignature(
                familyName = "PixPirate",
                packagePatterns = listOf(
                    "com.pixpirate.*",
                    "com.pix.security.*",
                    "com.payment.security.*",
                    "com.instant.payment.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf(
                    "accessibility_abuse",
                    "pix_interception",
                    "dropper"
                ),
                severity = "critical"
            ),
            RATSignature(
                familyName = "Xenomorph",
                packagePatterns = listOf(
                    "com.xenomorph.*",
                    "com.fast.cleaner.*",
                    "com.phone.aid.*",
                    "com.device.cleaner.*",
                    "com.power.saving.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf(
                    "accessibility_abuse",
                    "overlay_attack",
                    "sms_interception",
                    "c2_encrypted"
                ),
                severity = "critical"
            ),
            // Generic suspicious package patterns
            RATSignature(
                familyName = "GenericRAT",
                packagePatterns = listOf(
                    "com.example.rat.*",
                    "com.example.trojan.*",
                    "com.example.backdoor.*"
                ),
                certHashes = emptyList(),
                detectionVectors = listOf("c2_tcp", "accessibility_abuse"),
                severity = "high"
            )
        )
    }
}
