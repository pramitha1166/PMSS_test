/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.security

import lk.paymedia.pmss.core.PMSS
import lk.paymedia.pmss.core.PMSSModuleType
import lk.paymedia.pmss.core.`native`.PMSSNative
import lk.paymedia.pmss.core.models.PMSSAction
import lk.paymedia.pmss.core.models.Severity
import lk.paymedia.pmss.core.models.ThreatClass
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.core.util.PMSSLogger
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * F7 — Kotlin side of the native cross-check.
 *
 * Runs a parallel detector inside `libpmss_core.so` and compares its
 * result against the Java-layer detector's. The native result is
 * HMAC-SHA256-signed with a per-process key that lives only inside
 * the .so (mirrored once into this object via [PMSSNative.sessionKey])
 * so a Java-layer Frida hook that silences the Kotlin detector will
 * produce a disagreement that the caller surfaces as a CONFIG_TAMPERING
 * event.
 *
 * ## Threat model
 *
 * - **Kotlin detector hooked to return `false`** → native result still
 *   says `true`, HMAC verifies, `agreed=false`: treat as tamper, trust
 *   the native result.
 * - **Native JNI call hooked to return an arbitrary buffer** → HMAC
 *   verification fails (attacker doesn't have the session key), verdict
 *   is flagged `hmacValid=false`: treat as tamper, fall back to the
 *   Java result but still emit CONFIG_TAMPERING.
 * - **Native .so unloaded / stripped** → `sessionKey()` throws
 *   [UnsatisfiedLinkError]; [available] stays false, cross-check is a
 *   no-op, Java detection proceeds unchanged. The calling module is
 *   responsible for emitting its own tamper signal if the .so was
 *   mandatory.
 *
 * ## Thread safety
 *
 * Initialisation is guarded by a double-checked lock. Verification
 * uses a fresh `Mac` instance per call so concurrent callers do not
 * contend.
 */
object NativeCrossCheck {

    private const val TAG = "NativeCrossCheck"

    /** Result buffer layout — must match pmss_native_detect.c. */
    private const val PREFIX_LEN = 16
    private const val HMAC_LEN = 32
    private const val BUFFER_LEN = PREFIX_LEN + HMAC_LEN

    @Volatile
    private var sessionKey: ByteArray? = null

    @Volatile
    private var initialised = false

    @Volatile
    private var available = false

    private val initLock = Any()
    private val rng = SecureRandom()

    /**
     * Lazily fetch the session key from the .so. Safe to call more
     * than once; only the first successful call reads from native.
     *
     * If the .so is missing or the JNI method is not bound, marks
     * the cross-check as unavailable and returns false — callers then
     * skip the cross-check and proceed with Java-only detection.
     */
    private fun ensureInit(): Boolean {
        if (initialised) return available
        synchronized(initLock) {
            if (initialised) return available
            try {
                val key = PMSSNative.sessionKey()
                if (key.size != HMAC_LEN) {
                    PMSSLogger.e(TAG, "sessionKey returned invalid length: ${key.size}")
                    available = false
                } else {
                    sessionKey = key
                    available = true
                    PMSSLogger.d(TAG, "NativeCrossCheck ready (key len=${key.size})")
                }
            } catch (e: UnsatisfiedLinkError) {
                // Native library missing/stripped — fall back silently.
                PMSSLogger.w(TAG, "PMSSNative.sessionKey unavailable: ${e.message}")
                available = false
            } catch (e: Throwable) {
                PMSSLogger.e(TAG, "NativeCrossCheck init failed: ${e.message}")
                available = false
            }
            initialised = true
            return available
        }
    }

    /**
     * Verdict returned from each cross-check call.
     *
     * @property javaResult   The Java-layer detector's boolean result.
     * @property nativeResult The native detector's boolean result. Only
     *                        trustworthy when [hmacValid] is true.
     * @property agreed       Whether the two results match. Only
     *                        meaningful when [hmacValid] is true.
     * @property hmacValid    Whether the native HMAC verified against
     *                        the expected session key.
     * @property available    Whether the cross-check ran at all. When
     *                        false, the caller should treat this as a
     *                        no-op and keep using [javaResult] directly
     *                        without emitting a tamper event — missing
     *                        native is already covered by the SDK init
     *                        hard-fail path.
     */
    data class CrossCheckVerdict(
        val javaResult: Boolean,
        val nativeResult: Boolean,
        val agreed: Boolean,
        val hmacValid: Boolean,
        val available: Boolean
    ) {
        /**
         * True iff the cross-check ran and produced a trustworthy
         * result that conflicts with the Java detector — i.e. the
         * caller should emit a CONFIG_TAMPERING event AND prefer
         * [nativeResult] over [javaResult].
         */
        val tamperSuspected: Boolean
            get() = available && (!hmacValid || !agreed)

        /**
         * The result the caller should act on: the native result
         * when it's trustworthy, otherwise the Java result.
         */
        val trustedResult: Boolean
            get() = if (available && hmacValid) nativeResult else javaResult
    }

    /**
     * Emit a CONFIG_TAMPERING ThreatEvent describing a native-vs-Java
     * detector disagreement. Severity HIGH, action REPORT — we do not
     * escalate to BLOCK/KILL because the native result is already
     * trusted and the calling module will act on [CrossCheckVerdict.trustedResult].
     *
     * Reuses the standard [lk.paymedia.pmss.core.event.EventReporter]
     * path — same signing, queuing, and delivery as any other threat
     * event. We deliberately do NOT touch F14's separate `eventReporter`
     * binding on ConfigManager: that binding is for post-freeze config
     * tampering and the detector cross-check is a runtime-integrity
     * signal, not a config-mutation signal. Routing through the shared
     * reporter keeps the ThreatEvent signing / HMAC chain intact.
     *
     * If PMSS has not been initialised yet (e.g. cross-check ran during
     * module init before [PMSS.init] returned) we silently drop the
     * event — the subsequent detection cycle will re-run the check.
     *
     * @param detector Short label (e.g. "frida", "root", "emulator") put
     *                 into `offender_pkg` so operators can filter.
     * @param verdict  The cross-check verdict.
     * @param module   The module type to attribute the event to.
     */
    fun reportTamper(
        detector: String,
        verdict: CrossCheckVerdict,
        module: PMSSModuleType
    ) {
        if (!verdict.tamperSuspected) return
        try {
            val config = PMSS.getConfig()
            val deviceHash = PMSS.getDeviceHash()
            val sessionHash = PMSS.getSessionHash()
            val event = ThreatEvent(
                timestamp = java.time.Instant.now().toString(),
                appId = config.appId,
                deviceHash = deviceHash,
                sessionHash = sessionHash,
                module = module,
                threatClass = ThreatClass.CONFIG_TAMPERING,
                severity = Severity.HIGH,
                actionTaken = PMSSAction.REPORT,
                osVersion = android.os.Build.VERSION.RELEASE ?: "unknown",
                sdkVersion = lk.paymedia.pmss.core.BuildConfig.PMSS_SDK_VERSION,
                offenderPkg = "native_crosscheck:$detector:" +
                    "hmac=${verdict.hmacValid},agreed=${verdict.agreed}," +
                    "java=${verdict.javaResult},native=${verdict.nativeResult}",
                riskScore = PMSS.getPolicyEngine().sessionRiskScore
            )
            PMSS.getEventReporter().report(event)
            PMSSLogger.w(
                TAG,
                "CONFIG_TAMPERING emitted for $detector (hmacValid=${verdict.hmacValid}, " +
                    "agreed=${verdict.agreed})"
            )
        } catch (e: IllegalStateException) {
            // PMSS not initialised yet — drop silently.
            PMSSLogger.d(TAG, "PMSS not initialised; skipping tamper report")
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to emit tamper event: ${e.message}")
        }
    }

    fun crossCheckRoot(javaResult: Boolean): CrossCheckVerdict =
        crossCheck(javaResult) { nonce -> PMSSNative.nativeRootCheck(nonce) }

    fun crossCheckFrida(javaResult: Boolean): CrossCheckVerdict =
        crossCheck(javaResult) { nonce -> PMSSNative.nativeFridaCheck(nonce) }

    fun crossCheckEmulator(javaResult: Boolean): CrossCheckVerdict =
        crossCheck(javaResult) { nonce -> PMSSNative.nativeEmulatorCheck(nonce) }

    private inline fun crossCheck(
        javaResult: Boolean,
        nativeCall: (Long) -> ByteArray?
    ): CrossCheckVerdict {
        if (!ensureInit()) {
            return CrossCheckVerdict(
                javaResult = javaResult,
                nativeResult = javaResult,
                agreed = true,
                hmacValid = false,
                available = false
            )
        }

        val nonce = rng.nextLong()
        val buf: ByteArray? = try {
            nativeCall(nonce)
        } catch (e: UnsatisfiedLinkError) {
            PMSSLogger.w(TAG, "native detector unlinked: ${e.message}")
            null
        } catch (e: Throwable) {
            PMSSLogger.e(TAG, "native detector threw: ${e.message}")
            null
        }

        if (buf == null || buf.size != BUFFER_LEN) {
            PMSSLogger.w(TAG, "native result malformed (len=${buf?.size}) — tamper")
            return CrossCheckVerdict(
                javaResult = javaResult,
                nativeResult = javaResult,
                agreed = false,
                hmacValid = false,
                available = true
            )
        }

        val expected = computeHmac(buf.copyOfRange(0, PREFIX_LEN), nonce)
        val actual = buf.copyOfRange(PREFIX_LEN, BUFFER_LEN)
        val hmacValid = expected != null && constantTimeEquals(expected, actual)

        if (!hmacValid) {
            PMSSLogger.e(TAG, "native HMAC mismatch — JNI likely hooked")
            return CrossCheckVerdict(
                javaResult = javaResult,
                nativeResult = javaResult,
                agreed = false,
                hmacValid = false,
                available = true
            )
        }

        val nativeDetected = buf[0].toInt() != 0
        val agreed = nativeDetected == javaResult

        return CrossCheckVerdict(
            javaResult = javaResult,
            nativeResult = nativeDetected,
            agreed = agreed,
            hmacValid = true,
            available = true
        )
    }

    private fun computeHmac(prefix: ByteArray, nonce: Long): ByteArray? {
        val key = sessionKey ?: return null
        return try {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            mac.update(prefix)
            mac.update(nonceBytesLe(nonce))
            mac.doFinal()
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "HMAC compute failed: ${e.message}")
            null
        }
    }

    private fun nonceBytesLe(nonce: Long): ByteArray {
        val out = ByteArray(8)
        for (i in 0 until 8) {
            out[i] = ((nonce ushr (i * 8)) and 0xFF).toByte()
        }
        return out
    }

    private fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) diff = diff or (a[i].toInt() xor b[i].toInt())
        return diff == 0
    }
}
