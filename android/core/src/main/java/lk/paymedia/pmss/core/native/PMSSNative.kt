/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

@file:Suppress("PackageName") // `native` is a hard keyword; back-ticked on purpose.

package lk.paymedia.pmss.core.`native`

/**
 * Kotlin binding for `libpmss_core.so`.
 *
 * The library is loaded in the class initializer — the first access to
 * [PMSSNative] triggers `System.loadLibrary("pmss_core")`. If the native
 * library is missing or stripped, an [UnsatisfiedLinkError] is thrown
 * at that point, which [lk.paymedia.pmss.core.PMSS.init] converts into
 * a hard startup failure so the SDK refuses to run without its native
 * half.
 *
 * Surface:
 *  - [ping] — JNI smoke test (returns 42).
 *  - [verifyKillSwitchSig] — F1 hardening; runs ECDSA-P256 verify inside
 *    the .so via mbedTLS so Java-layer Frida hooks on
 *    `javax.crypto.Signature.verify` no longer bypass the check.
 *  - [expectedPubkeySha256] — exposes the baked-in pubkey SHA-256 so
 *    Kotlin can cross-check the embedded pubkey constant against the
 *    native-side expected hash.
 *
 * F7 (hook-resistant detectors) and F8 (native kill path) will add
 * further `external fun` declarations here.
 */
internal object PMSSNative {

    init {
        System.loadLibrary("pmss_core")
    }

    /**
     * JNI smoke test. Returns the magic constant 42 if the native
     * library loaded and the JNI method table resolved correctly.
     */
    external fun ping(): Int

    /**
     * Verifies an ECDSA-P256 / SHA-256 signature inside `libpmss_core.so`.
     *
     * @param pubkey    DER-encoded SubjectPublicKeyInfo of the signing key.
     * @param payload   Raw payload bytes that were signed.
     * @param signature DER-encoded ECDSA signature.
     * @return true iff the native mbedTLS verifier accepts the signature
     *         AND the SHA-256 of [pubkey] matches the value baked into
     *         the .so at build time.
     */
    external fun verifyKillSwitchSig(
        pubkey: ByteArray,
        payload: ByteArray,
        signature: ByteArray
    ): Boolean

    /**
     * The 32-byte SHA-256 of the pubkey that the native verifier will
     * accept. Used by [lk.paymedia.pmss.core.killswitch.KillSwitchVerifier]
     * to cross-check the embedded Base64 pubkey constant: if Kotlin's
     * hash ≠ native's hash then something was tampered and the verifier
     * refuses to run.
     */
    external fun expectedPubkeySha256(): ByteArray

    /**
     * F7 — returns the 32-byte per-process session HMAC key from the .so.
     *
     * The key is generated on first invocation by reading /dev/urandom
     * inside `libpmss_core.so`. Kotlin consumers (specifically
     * [lk.paymedia.pmss.core.security.NativeCrossCheck]) mirror this
     * key to re-compute the HMAC that the native detector appends to
     * each result buffer, so a Java-layer Frida hook on the Kotlin
     * detector cannot forge matching results without also going
     * out-of-process to steal the key.
     *
     * Intended to be read exactly once during SDK init. Subsequent
     * calls return the same bytes and log a WARN on the native side.
     */
    external fun sessionKey(): ByteArray

    /**
     * F7 — native root detector.
     *
     * Checks a minimal trusted set of su / Magisk paths via `access()`
     * and returns a 48-byte result buffer:
     *
     *   [0]    : detected flag (0 or 1)
     *   [1..2] : signal_count (uint16 little-endian)
     *   [3..15]: reserved (zero)
     *   [16..47]: HMAC-SHA256(plaintext[0..15] || nonce[0..7], sessionKey)
     *
     * The nonce is serialised little-endian. Two calls with the same
     * nonce produce identical buffers, which is used by the cross-check
     * layer to verify the native side wasn't hooked to return a fixed
     * value.
     */
    external fun nativeRootCheck(nonce: Long): ByteArray

    /**
     * F7 — native Frida detector. Same buffer layout as [nativeRootCheck].
     */
    external fun nativeFridaCheck(nonce: Long): ByteArray

    /**
     * F7 — native emulator detector. Same buffer layout as [nativeRootCheck].
     */
    external fun nativeEmulatorCheck(nonce: Long): ByteArray

    /**
     * F8 — Terminate the host process via a raw `exit_group` syscall.
     *
     * The native implementation emits an inline `svc #0` instruction with
     * the syscall number in `x8` (arm64) / `r7` (armv7a), bypassing libc
     * `exit`/`_exit` and the Java `Process.killProcess` path entirely.
     * This avoids PLT entries and `syscall(3)` trampolines so a Frida
     * hook cannot simply stub the function.
     *
     * The return type is [Nothing] to reflect that control never returns
     * to the caller on any supported ABI. On the pathological case where
     * an attacker has installed a seccomp filter that redirects `svc`,
     * the native side falls back to `kill(SIGKILL)` then `_exit`.
     *
     * Must only be invoked from
     * [lk.paymedia.pmss.core.enforcement.ActionEnforcer]. That call site
     * is responsible for [lk.paymedia.pmss.core.util.InternalCallerCheck]
     * before delegating here; the `external fun` itself cannot enforce
     * the check because `PMSSNative` is `internal` and callers already
     * pass the visibility gate.
     */
    external fun nativeKill(exitCode: Int): Nothing

    /**
     * F8 — Spawn the BLOCK-activity watchdog thread.
     *
     * The watchdog lives in native code. Every ~500ms it calls back into
     * [watchdogTick] to ask whether the BLOCK UI is still foreground;
     * three consecutive failed re-launches escalate to [nativeKill]
     * inside the native thread (unhookable from Java).
     *
     * Safe to call multiple times — the native side uses an atomic latch
     * so only the first call actually spawns a thread.
     */
    external fun startBlockWatchdog()

    /**
     * F8 — Watchdog tick callback, invoked by the native pthread.
     *
     * Return codes consumed by the watchdog:
     *   - 0 : BLOCK UI is foreground, healthy.
     *   - 1 : BLOCK UI was missing; re-launch succeeded.
     *   - 2 : BLOCK UI was missing; re-launch failed. Three consecutive
     *         `2`s cause the native thread to call `nativeKill(1)`.
     *
     * The callback is installed as `@JvmStatic` so native-side
     * `GetStaticMethodID` resolves it by the signature `()I`.
     */
    @JvmStatic
    fun watchdogTick(): Int {
        return try {
            lk.paymedia.pmss.core.enforcement.ActionEnforcer.onWatchdogTick()
        } catch (t: Throwable) {
            // A throw here would propagate into the native thread and
            // latch as a pending JNI exception. Swallow and report "ok"
            // so the watchdog stays conservative.
            0
        }
    }
}
