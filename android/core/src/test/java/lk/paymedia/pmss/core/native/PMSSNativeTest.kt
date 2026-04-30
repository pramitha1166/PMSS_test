/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

@file:Suppress("PackageName")

package lk.paymedia.pmss.core.`native`

import org.junit.Ignore
import org.junit.Test

/**
 * Placeholder for JVM unit tests against [PMSSNative].
 *
 * `libpmss_core.so` is built for Android ABIs only (armeabi-v7a,
 * arm64-v8a) and cannot be loaded inside a host-JVM unit test — the
 * `System.loadLibrary("pmss_core")` call in [PMSSNative]'s initializer
 * would throw `UnsatisfiedLinkError`.
 *
 * The real smoke test for the JNI bridge belongs in `src/androidTest/`
 * as an instrumented test that runs on a device/emulator. That test is
 * deliberately not created by this toolchain task; it will be added
 * alongside the F1/F7/F8 native implementations.
 */
class PMSSNativeTest {

    @Test
    @Ignore("Native library only loadable on Android runtime; see androidTest/.")
    fun pingReturnsFortyTwo() {
        // Intentionally empty. See the class KDoc for rationale.
    }
}
