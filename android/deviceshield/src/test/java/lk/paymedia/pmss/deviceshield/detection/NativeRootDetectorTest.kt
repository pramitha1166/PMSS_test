/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.detection

import com.google.common.truth.Truth.assertThat
import org.junit.Test

/**
 * Unit tests for [NativeRootDetector].
 *
 * On JVM test host, the native library cannot load, so these tests
 * verify the graceful fallback behavior (no context = no init).
 */
class NativeRootDetectorTest {

    @Test
    fun `isAvailable returns false without init`() {
        assertThat(NativeRootDetector.isAvailable()).isFalse()
    }

    @Test
    fun `probe returns empty signals and no tamper without init`() {
        val result = NativeRootDetector.probe()
        assertThat(result.signals).isEmpty()
        assertThat(result.tampered).isFalse()
    }

    @Test
    fun `isLoadBlocked returns false without init`() {
        assertThat(NativeRootDetector.isLoadBlocked()).isFalse()
    }

    @Test
    fun `probe returns ProbeResult type`() {
        val result = NativeRootDetector.probe()
        assertThat(result).isNotNull()
        assertThat(result).isInstanceOf(NativeRootDetector.ProbeResult::class.java)
    }
}
