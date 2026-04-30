/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.killswitch

import android.content.Context
import android.content.SharedPreferences
import android.util.Base64
import com.squareup.moshi.Moshi
import com.squareup.moshi.Types
import com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory
import lk.paymedia.pmss.core.`native`.PMSSNative
import lk.paymedia.pmss.core.models.PMSSAction
import lk.paymedia.pmss.core.util.InternalCallerCheck
import lk.paymedia.pmss.core.util.PMSSLogger
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Collections
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Verifies and manages the kill switch state.
 *
 * ## Verification Steps
 * 1. Verify ECDSA-P256 signature against the embedded public key
 * 2. Decode and validate the payload fields
 * 3. Check `appId` matches the running app
 * 4. Check `sdkVersions` range includes this SDK version
 * 5. Check `expiresAt` > now AND `issuedAt` < now
 * 6. Check `expiresAt - issuedAt` <= 72 hours (hardcoded max TTL)
 * 7. Check nonce hasn't been seen before
 * 8. Enforce monotonic `issuedAt` (F6 — replay resistance across restarts)
 *
 * ## Thread Safety
 * All fields use atomic types, concurrent collections, or synchronized
 * wrappers. Persistence (EncryptedSharedPreferences) survives process
 * restarts so a captured payload cannot be replayed after a relaunch.
 */
class KillSwitchVerifier {

    companion object {
        private const val TAG = "KillSwitch"

        /** Maximum TTL for a kill switch payload (72 hours in milliseconds). */
        private const val MAX_TTL_MS = 72L * 60 * 60 * 1000

        /** Persisted state file (EncryptedSharedPreferences). */
        internal const val PREFS_FILE_NAME = "pmss_killswitch_state"

        /** Maximum nonces we remember across restarts. When exceeded we keep the 512 most recent. */
        internal const val MAX_PERSISTED_NONCES = 1024
        internal const val HALF_MAX_PERSISTED_NONCES = MAX_PERSISTED_NONCES / 2

        internal const val KEY_SEEN_NONCES = "seen_nonces"
        internal const val KEY_MAX_ISSUED_AT_EPOCH_MS = "max_issued_at_epoch_ms"

        /**
         * The embedded ECDSA-P256 public key for signature verification (Base64-encoded DER).
         * In production, replace with the actual public key.
         * The private key NEVER exists on any server — it lives on an air-gapped HSM.
         */
        private const val EMBEDDED_PUBLIC_KEY_BASE64 = "REPLACE_WITH_ACTUAL_KILLSWITCH_PUBLIC_KEY"

        @Volatile
        private var instance: KillSwitchVerifier? = null

        fun getInstance(): KillSwitchVerifier {
            return instance ?: synchronized(this) {
                instance ?: KillSwitchVerifier().also { instance = it }
            }
        }

        /** Test-only hook used to reset the singleton between cases. */
        internal fun resetForTest() {
            synchronized(this) { instance = null }
        }
    }

    private val isEnforcementDisabled = AtomicBoolean(false)
    private val expiresAtRef = AtomicReference<Date?>(null)

    /**
     * Insertion-ordered, thread-safe set of nonces we have previously accepted.
     * Insertion order is preserved so we can drop the oldest entries when
     * bounding the size during persistence.
     */
    private val seenNonces: MutableSet<String> =
        Collections.synchronizedSet(LinkedHashSet<String>())

    /** Highest `issuedAt` (epoch ms) of any payload we have accepted. */
    private val maxIssuedAtEpochMs = AtomicLong(0L)

    @Volatile
    private var prefs: SharedPreferences? = null

    private val persistenceLock = Any()

    private val moshi: Moshi = Moshi.Builder()
        .addLast(KotlinJsonAdapterFactory())
        .build()

    private val nonceListAdapter = moshi.adapter<List<String>>(
        Types.newParameterizedType(List::class.java, String::class.java)
    )

    private val isoFormat: SimpleDateFormat
        get() = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }

    // MARK: - Initialization / Persistence (F6)

    /**
     * Initializes the persistent nonce + monotonic-issuedAt store.
     *
     * Uses [androidx.security.crypto.EncryptedSharedPreferences] so the
     * replay-protection state is encrypted at rest. Falls back to in-memory
     * only (with a WARN log) if EncryptedSharedPreferences cannot be set
     * up — e.g. AndroidKeystore unavailable on a JVM unit-test runtime or
     * the provided [Context] cannot vend SharedPreferences.
     */
    internal fun initialize(context: Context) {
        synchronized(persistenceLock) {
            prefs = try {
                androidx.security.crypto.EncryptedSharedPreferences.create(
                    PREFS_FILE_NAME,
                    androidx.security.crypto.MasterKeys.getOrCreate(
                        androidx.security.crypto.MasterKeys.AES256_GCM_SPEC
                    ),
                    context,
                    androidx.security.crypto.EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    androidx.security.crypto.EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
                )
            } catch (t: Throwable) {
                // Try plain SharedPreferences as a last resort; if even that
                // fails, we run with in-memory-only replay protection.
                try {
                    context.getSharedPreferences(PREFS_FILE_NAME, Context.MODE_PRIVATE)
                } catch (inner: Throwable) {
                    PMSSLogger.w(
                        TAG,
                        "Nonce persistence unavailable — replay protection degraded until restart"
                    )
                    null
                }
            }

            val p = prefs ?: return@synchronized
            try {
                val serialized = p.getString(KEY_SEEN_NONCES, null)
                if (!serialized.isNullOrEmpty()) {
                    val loaded = nonceListAdapter.fromJson(serialized)
                    if (loaded != null) {
                        // Preserve stored order when merging into the in-memory set.
                        seenNonces.addAll(loaded)
                    }
                }
                val loadedMax = p.getLong(KEY_MAX_ISSUED_AT_EPOCH_MS, 0L)
                if (loadedMax > maxIssuedAtEpochMs.get()) {
                    maxIssuedAtEpochMs.set(loadedMax)
                }
            } catch (t: Throwable) {
                PMSSLogger.w(
                    TAG,
                    "Failed to load persisted kill-switch state: ${t.javaClass.simpleName}"
                )
            }
        }
    }

    // MARK: - Public API

    /**
     * Whether the kill switch is currently active (enforcement downgraded).
     * Checks TTL expiry automatically.
     */
    val isActive: Boolean
        get() {
            if (!isEnforcementDisabled.get()) return false
            val expiry = expiresAtRef.get() ?: return false
            if (Date().after(expiry)) {
                // Expired — auto-recover
                deactivate()
                PMSSLogger.i(TAG, "Kill switch expired, enforcement restored")
                return false
            }
            return true
        }

    /**
     * Verifies a signed kill switch payload and activates it if valid.
     *
     * ## Visibility (F12 security fix)
     *
     * This API is `internal` and guarded by [InternalCallerCheck] so
     * that in-process attackers (Frida, reflection, integrator code)
     * cannot inject an attacker-crafted kill switch payload to
     * downgrade enforcement. The stack-trace based check is a **weak
     * defence** — real hardening lives in the F7 native cross-check.
     *
     * @param signedPayload The signed kill switch from the backend.
     * @param currentAppId The running app's ID.
     * @param currentSdkVersion The SDK version string.
     * @return The verification result.
     */
    internal fun verify(
        signedPayload: SignedKillSwitch,
        currentAppId: String,
        currentSdkVersion: String
    ): VerificationResult {
        InternalCallerCheck.assertInternalCaller()
        // 1. Verify ECDSA signature
        if (!verifySignature(signedPayload.payload, signedPayload.signature)) {
            PMSSLogger.w(TAG, "Kill switch rejected: invalid signature")
            return VerificationResult.INVALID_SIGNATURE
        }

        // 2. Decode payload
        val payload = try {
            moshi.adapter(KillSwitchPayload::class.java)
                .fromJson(signedPayload.payload)
        } catch (e: Exception) {
            PMSSLogger.w(TAG, "Kill switch rejected: malformed payload")
            return VerificationResult.MALFORMED_PAYLOAD
        } ?: return VerificationResult.MALFORMED_PAYLOAD

        return verifyPayloadInternal(payload, currentAppId, currentSdkVersion)
    }

    /**
     * Post-signature verification pipeline. Exposed as `internal` so unit
     * tests can exercise the replay / monotonic logic without needing a
     * real ECDSA signature (the embedded public key is a build-time
     * placeholder, so [verify] rejects everything in tests).
     */
    internal fun verifyPayloadInternal(
        payload: KillSwitchPayload,
        currentAppId: String,
        currentSdkVersion: String
    ): VerificationResult {
        // 3. Validate action
        if (payload.action != "disable_enforcement") {
            return VerificationResult.UNKNOWN_ACTION
        }

        // 4. Check app ID
        if (payload.appId != currentAppId) {
            return VerificationResult.APP_ID_MISMATCH
        }

        // 5. Check SDK version range
        if (!versionInRange(currentSdkVersion, payload.sdkVersions)) {
            return VerificationResult.VERSION_MISMATCH
        }

        // 6. Check time bounds
        val now = Date()
        val issuedAt = try { isoFormat.parse(payload.issuedAt) } catch (e: Exception) { null }
            ?: return VerificationResult.MALFORMED_PAYLOAD
        val expiresAt = try { isoFormat.parse(payload.expiresAt) } catch (e: Exception) { null }
            ?: return VerificationResult.MALFORMED_PAYLOAD

        if (issuedAt.after(now)) return VerificationResult.NOT_YET_VALID
        if (expiresAt.before(now)) return VerificationResult.EXPIRED

        // 7. Check max TTL (hardcoded 72h — cannot be overridden by payload)
        val ttlMs = expiresAt.time - issuedAt.time
        if (ttlMs > MAX_TTL_MS) {
            PMSSLogger.w(TAG, "Kill switch rejected: TTL ${ttlMs / 1000}s exceeds max ${MAX_TTL_MS / 1000}s")
            return VerificationResult.TTL_EXCEEDED
        }

        // 8. Monotonic issuedAt (F6) — rejects replays of strictly older
        // legitimate payloads even if their nonce isn't cached yet.
        val issuedAtMs = issuedAt.time
        if (issuedAtMs < maxIssuedAtEpochMs.get()) {
            PMSSLogger.w(TAG, "Kill switch rejected: issuedAt regresses below high-water mark")
            return VerificationResult.REPLAY_DETECTED
        }

        // 9. Nonce replay check + atomic acceptance
        synchronized(seenNonces) {
            if (seenNonces.contains(payload.nonce)) {
                return VerificationResult.REPLAY_DETECTED
            }
            seenNonces.add(payload.nonce)
        }

        // Update monotonic watermark.
        while (true) {
            val prev = maxIssuedAtEpochMs.get()
            val next = maxOf(prev, issuedAtMs)
            if (prev == next || maxIssuedAtEpochMs.compareAndSet(prev, next)) break
        }

        // Persist synchronously. A failure must not break enforcement.
        persistState()

        // All checks passed — activate
        isEnforcementDisabled.set(true)
        expiresAtRef.set(expiresAt)

        PMSSLogger.w(TAG,
            "Kill switch ACTIVATED: ${payload.reason}. Expires: ${payload.expiresAt}. " +
            "Enforcement downgraded to REPORT."
        )

        return VerificationResult.VALID
    }

    /**
     * Writes the current `seenNonces` (bounded to [MAX_PERSISTED_NONCES]) and
     * `maxIssuedAtEpochMs` to the encrypted prefs. No-op when prefs setup
     * failed during [initialize]. Safe to call on any thread.
     */
    private fun persistState() {
        val p = prefs ?: return
        try {
            val snapshot: List<String> = synchronized(seenNonces) {
                if (seenNonces.size > MAX_PERSISTED_NONCES) {
                    // Drop the oldest half; keep the 512 most recent (by
                    // insertion order) in both the in-memory set and prefs.
                    val all = ArrayList(seenNonces)
                    val keep = all.subList(all.size - HALF_MAX_PERSISTED_NONCES, all.size)
                    val kept = ArrayList(keep)
                    seenNonces.clear()
                    seenNonces.addAll(kept)
                    kept
                } else {
                    ArrayList(seenNonces)
                }
            }
            val encoded = nonceListAdapter.toJson(snapshot)
            p.edit()
                .putString(KEY_SEEN_NONCES, encoded)
                .putLong(KEY_MAX_ISSUED_AT_EPOCH_MS, maxIssuedAtEpochMs.get())
                .apply()
        } catch (t: Throwable) {
            PMSSLogger.w(
                TAG,
                "Failed to persist kill-switch replay state: ${t.javaClass.simpleName}"
            )
        }
    }

    /**
     * Manually deactivates the kill switch (restores enforcement).
     *
     * Internal PMSS API — external callers are rejected by
     * [InternalCallerCheck.assertInternalCaller]. Note: this is a weak
     * stack-trace defence; reflection and Frida can bypass it. Real
     * hardening comes from F7's native cross-check.
     */
    internal fun deactivate() {
        InternalCallerCheck.assertInternalCaller()
        isEnforcementDisabled.set(false)
        expiresAtRef.set(null)
    }

    /**
     * Downgrades an action if the kill switch is active.
     * BLOCK, KILL, and WARN are downgraded to REPORT.
     * ALLOW and REPORT pass through unchanged.
     */
    fun applyKillSwitch(action: PMSSAction): PMSSAction {
        if (!isActive) return action

        return when (action) {
            PMSSAction.KILL, PMSSAction.BLOCK, PMSSAction.WARN -> PMSSAction.REPORT
            else -> action
        }
    }

    // MARK: - Test-only accessors

    internal fun seenNonceCountForTest(): Int = synchronized(seenNonces) { seenNonces.size }

    internal fun maxIssuedAtEpochMsForTest(): Long = maxIssuedAtEpochMs.get()

    // MARK: - Signature Verification

    /**
     * F1 hardening — verify runs inside `libpmss_core.so` via mbedTLS.
     *
     * Frida hooks on `javax.crypto.Signature.verify` /
     * `java.security.KeyFactory.generatePublic` no longer bypass this
     * path: the ECDSA curve math happens behind the JNI boundary in
     * [PMSSNative.verifyKillSwitchSig]. An attacker who wants to forge
     * a kill-switch acceptance now has to hook the native function
     * itself, which will be further hardened by the F7 HMAC cross-check.
     *
     * We additionally cross-check the SHA-256 of the Kotlin-embedded
     * pubkey against the hash baked into the .so. If they disagree
     * someone has tampered with exactly one half of the verifier; both
     * sides log ERROR and we refuse to verify.
     *
     * The SDK must not run without the native library — if
     * [PMSSNative]'s class initializer fails, `UnsatisfiedLinkError`
     * propagates out of [PMSS.init] at startup; we do not carry a
     * Java fallback that Frida could re-enable.
     */
    private fun verifySignature(payload: String, signatureBase64: String): Boolean {
        if (EMBEDDED_PUBLIC_KEY_BASE64 == "REPLACE_WITH_ACTUAL_KILLSWITCH_PUBLIC_KEY") {
            PMSSLogger.e(TAG, "Kill switch public key not configured — rejecting all payloads")
            return false
        }

        val publicKeyBytes: ByteArray = try {
            Base64.decode(EMBEDDED_PUBLIC_KEY_BASE64, Base64.NO_WRAP)
        } catch (e: IllegalArgumentException) {
            PMSSLogger.e(TAG, "Kill switch pubkey is not valid Base64", e)
            return false
        }

        // Cross-check Kotlin-side pubkey hash against native-side expected
        // hash. A mismatch implies one of the two constants has been
        // tampered (or the tenant build did not patch the native
        // EXPECTED_PUBKEY_SHA256 — placeholder is all-zeros).
        val kotlinHash = MessageDigest.getInstance("SHA-256").digest(publicKeyBytes)
        val nativeHash: ByteArray = try {
            PMSSNative.expectedPubkeySha256()
        } catch (e: UnsatisfiedLinkError) {
            // PMSSNative init would normally have thrown in PMSS.init;
            // we should not reach here. Fail closed.
            PMSSLogger.e(TAG, "Native kill-switch verifier unavailable", e)
            return false
        }

        if (nativeHash.size != 32 || kotlinHash.size != 32 ||
            !MessageDigest.isEqual(kotlinHash, nativeHash)) {
            if (nativeHash.all { it == 0.toByte() }) {
                PMSSLogger.e(TAG,
                    "Native EXPECTED_PUBKEY_SHA256 is placeholder — " +
                    "tenant build did not patch the .so. Refusing to verify."
                )
            } else {
                PMSSLogger.e(TAG,
                    "Kill-switch pubkey hash mismatch between Kotlin and native — " +
                    "possible tamper. Refusing to verify."
                )
            }
            return false
        }

        val signatureBytes: ByteArray = try {
            Base64.decode(signatureBase64, Base64.NO_WRAP)
        } catch (e: IllegalArgumentException) {
            PMSSLogger.w(TAG, "Kill switch signature is not valid Base64")
            return false
        }

        return try {
            PMSSNative.verifyKillSwitchSig(
                publicKeyBytes,
                payload.toByteArray(Charsets.UTF_8),
                signatureBytes
            )
        } catch (e: UnsatisfiedLinkError) {
            PMSSLogger.e(TAG, "Native kill-switch verifier unavailable", e)
            false
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Kill switch signature verification error", e)
            false
        }
    }

    // MARK: - Version Range Matching

    /**
     * Simple SemVer range check. Supports ">=X.Y.Z <A.B.C" format.
     */
    private fun versionInRange(version: String, range: String): Boolean {
        val parts = range.split(" ")
        for (part in parts) {
            val trimmed = part.trim()
            when {
                trimmed.startsWith(">=") -> {
                    if (compareVersions(version, trimmed.removePrefix(">=")) < 0) return false
                }
                trimmed.startsWith(">") -> {
                    if (compareVersions(version, trimmed.removePrefix(">")) <= 0) return false
                }
                trimmed.startsWith("<=") -> {
                    if (compareVersions(version, trimmed.removePrefix("<=")) > 0) return false
                }
                trimmed.startsWith("<") -> {
                    if (compareVersions(version, trimmed.removePrefix("<")) >= 0) return false
                }
                trimmed.startsWith("=") -> {
                    if (compareVersions(version, trimmed.removePrefix("=")) != 0) return false
                }
            }
        }
        return true
    }

    private fun compareVersions(a: String, b: String): Int {
        val aParts = a.split(".").mapNotNull { it.toIntOrNull() }
        val bParts = b.split(".").mapNotNull { it.toIntOrNull() }
        val count = maxOf(aParts.size, bParts.size)
        for (i in 0 until count) {
            val aVal = aParts.getOrElse(i) { 0 }
            val bVal = bParts.getOrElse(i) { 0 }
            if (aVal < bVal) return -1
            if (aVal > bVal) return 1
        }
        return 0
    }

    enum class VerificationResult {
        VALID,
        INVALID_SIGNATURE,
        MALFORMED_PAYLOAD,
        UNKNOWN_ACTION,
        APP_ID_MISMATCH,
        VERSION_MISMATCH,
        NOT_YET_VALID,
        EXPIRED,
        TTL_EXCEEDED,
        REPLAY_DETECTED
    }
}
