/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.enforcement

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKeys
import lk.paymedia.pmss.core.util.InternalCallerCheck
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * F8 — persistent "kill requested" flag.
 *
 * When a KILL or BLOCK action is enforced we first write a small record
 * into encrypted-shared-preferences. On the next SDK cold start
 * [PMSS.init] reads this record FIRST; if present the SDK launches
 * [PMSSBlockedActivity] and schedules another `nativeKill` — ensuring
 * that an attacker who somehow intercepted the initial termination path
 * (e.g. by hooking `exit_group` via a seccomp filter) still cannot use
 * the app on the subsequent launch.
 *
 * Storage file: `pmss_enforcement_state` (EncryptedSharedPreferences with
 * AES-256/GCM values, AES-256/SIV keys).
 *
 * Fallback: if EncryptedSharedPreferences fails to initialize (unit-test
 * JVM, Keystore missing, etc.) we fall back to plain
 * [SharedPreferences] — the record is less confidential but the SDK's
 * cold-start re-enforcement behaviour still works.
 */
internal object EnforcementState {

    private const val TAG = "EnforcementState"

    /** Preferences file name. */
    internal const val PREFS_FILE_NAME = "pmss_enforcement_state"

    internal const val KEY_KILL_REQUESTED = "kill_requested"
    internal const val KEY_KILL_REASON = "kill_reason"
    internal const val KEY_KILL_TIMESTAMP = "kill_timestamp"

    @Volatile
    private var prefs: SharedPreferences? = null

    /**
     * Opens the persistent store. Idempotent — subsequent calls return
     * the same instance. Must be called before any other method.
     */
    internal fun initialize(context: Context) {
        if (prefs != null) return
        synchronized(this) {
            if (prefs != null) return
            prefs = try {
                EncryptedSharedPreferences.create(
                    PREFS_FILE_NAME,
                    MasterKeys.getOrCreate(MasterKeys.AES256_GCM_SPEC),
                    context,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
                )
            } catch (t: Throwable) {
                PMSSLogger.w(
                    TAG,
                    "EncryptedSharedPreferences unavailable — falling back to plain SharedPreferences"
                )
                try {
                    context.getSharedPreferences(PREFS_FILE_NAME, Context.MODE_PRIVATE)
                } catch (inner: Throwable) {
                    PMSSLogger.e(
                        TAG,
                        "Persistent enforcement state unavailable — cold-start re-enforcement disabled",
                        inner
                    )
                    null
                }
            }
        }
    }

    /**
     * Test-only seam — allows unit tests to inject a pre-built
     * SharedPreferences (e.g. a mock). Intentionally package-private.
     */
    internal fun installForTest(testPrefs: SharedPreferences?) {
        prefs = testPrefs
    }

    /**
     * Atomically records that a KILL (or blocking escalation) has been
     * requested. This is written just BEFORE calling `nativeKill` or
     * launching the BLOCK activity, so that even if the process never
     * terminates cleanly the next cold start can re-enforce.
     */
    internal fun markKillRequested(reason: String, timestampMs: Long) {
        val p = prefs ?: return
        p.edit()
            .putBoolean(KEY_KILL_REQUESTED, true)
            .putString(KEY_KILL_REASON, reason)
            .putLong(KEY_KILL_TIMESTAMP, timestampMs)
            .commit() // apply() is async; we may be moments away from exit_group.
    }

    /** Snapshot of a persisted kill request, if any. */
    internal data class Snapshot(
        val requested: Boolean,
        val reason: String?,
        val timestampMs: Long
    )

    /**
     * Reads the current persisted state. Called as the very first thing
     * in [PMSS.init] to detect a cold-start after a prior KILL.
     */
    internal fun read(): Snapshot {
        val p = prefs ?: return Snapshot(false, null, 0L)
        val requested = p.getBoolean(KEY_KILL_REQUESTED, false)
        val reason = p.getString(KEY_KILL_REASON, null)
        val ts = p.getLong(KEY_KILL_TIMESTAMP, 0L)
        return Snapshot(requested, reason, ts)
    }

    /**
     * Clears the kill-requested flag. Guarded by [InternalCallerCheck]
     * so only PMSS-internal callers (specifically, the policy layer
     * when the kill-switch expires) can rearm the SDK.
     */
    internal fun clearKillRequested() {
        InternalCallerCheck.assertInternalCaller()
        val p = prefs ?: return
        p.edit()
            .remove(KEY_KILL_REQUESTED)
            .remove(KEY_KILL_REASON)
            .remove(KEY_KILL_TIMESTAMP)
            .commit()
    }
}
