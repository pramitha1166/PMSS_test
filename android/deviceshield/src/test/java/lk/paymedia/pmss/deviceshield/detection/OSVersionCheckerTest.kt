/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.detection

import com.google.common.truth.Truth.assertThat
import org.junit.Test

/**
 * Unit tests for [OSVersionChecker].
 *
 * These tests verify the scoring logic based on OS version and
 * security patch age. Note that [OSVersionChecker.check] reads
 * system properties directly and cannot be fully mocked in unit
 * tests without instrumentation, so these tests focus on the
 * result contract.
 */
class OSVersionCheckerTest {

    private val checker = OSVersionChecker()

    @Test
    fun `check returns a valid result`() {
        val result = checker.check()

        assertThat(result.score).isIn(listOf(10, 40, 70, 100))
        assertThat(result.sdkInt).isAtLeast(0) // 0 in unit test stubs, real value on device
        assertThat(result.securityPatchLevel).isNotNull()
        assertThat(result.osAgeBracket).isNotEmpty()
        assertThat(result.patchAgeMonths).isAtLeast(0)
    }

    @Test
    fun `score is one of the defined brackets`() {
        val result = checker.check()

        assertThat(result.score).isIn(listOf(10, 40, 70, 100))
    }

    @Test
    fun `os age bracket matches score`() {
        val result = checker.check()

        when (result.score) {
            100 -> assertThat(result.osAgeBracket).isEqualTo("current")
            70 -> assertThat(result.osAgeBracket).isEqualTo("slightly_outdated")
            40 -> assertThat(result.osAgeBracket).isEqualTo("outdated")
            10 -> assertThat(result.osAgeBracket).isEqualTo("severely_outdated")
        }
    }

    @Test
    fun `latest SDK int constant is reasonable`() {
        // Ensure the constant is set to a valid Android API level
        assertThat(OSVersionChecker.LATEST_SDK_INT).isAtLeast(33)
        assertThat(OSVersionChecker.LATEST_SDK_INT).isAtMost(40)
    }
}
