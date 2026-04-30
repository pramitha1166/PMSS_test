/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.enforcement

import lk.paymedia.pmss.core.`native`.PMSSNative
import org.junit.Ignore
import org.junit.Test

/**
 * F8 — instrumented test scaffold for [PMSSNative.nativeKill].
 *
 * Note on runnability: calling `nativeKill` terminates the test process
 * via a raw `exit_group` syscall, which naturally crashes the AndroidX
 * test runner. We therefore SKIP by default. Two ways to exercise this
 * test manually:
 *
 *  1. Run in a dedicated isolated process by adding
 *     `android:process=":pmss_nativekill_test"` to the test manifest and
 *     removing the `@Ignore`. The instrumentation will observe the
 *     forked process dying with exit code 1 and report a pass.
 *
 *  2. Use a debug-only JNI entry point that returns instead of exiting,
 *     guarded by `BuildConfig.DEBUG`, to verify the entry point is
 *     resolvable without actually terminating.
 *
 * Neither is wired up here because F8's acceptance criteria only
 * require the scaffold; real exit verification belongs in device-farm
 * runs where the tester can observe `logcat`.
 */
class NativeKillInstrumentedTest {

    @Test
    @Ignore("nativeKill terminates the test process; run manually in an isolated process")
    fun nativeKill_terminatesProcess() {
        // When re-enabled: the line below must never return. The test
        // runner should observe SIGKILL-equivalent termination with
        // exit status 1.
        PMSSNative.nativeKill(1)
        // If we ever reach here the raw syscall was intercepted — fail.
        throw AssertionError("nativeKill returned; exit_group was intercepted")
    }

    @Test
    @Ignore("Requires native library + Activity context; run on device")
    fun startBlockWatchdog_isIdempotent() {
        // Smoke test: multiple calls should not crash and should not
        // spawn multiple watchdog threads (verified by /proc/self/task
        // count if needed in a device-farm run).
        PMSSNative.startBlockWatchdog()
        PMSSNative.startBlockWatchdog()
        PMSSNative.startBlockWatchdog()
    }
}
