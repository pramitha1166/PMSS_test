/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.deviceshield.attestation

import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkAll
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [PlayIntegrityManager].
 *
 * These tests verify the manager's error handling and result
 * construction. Full integration with Google Play Integrity API
 * requires instrumented tests with a configured Google Cloud project.
 */
class PlayIntegrityManagerTest {

    private lateinit var context: Context

    @Before
    fun setUp() {
        context = mockk(relaxed = true)

        // Mock IntegrityManagerFactory to throw — Play Services is not
        // available in a unit test environment. This prevents the
        // suspendCancellableCoroutine from hanging indefinitely.
        mockkStatic(IntegrityManagerFactory::class)
        every {
            IntegrityManagerFactory.create(any())
        } throws IllegalStateException("Play Services not available in unit tests")
    }

    @After
    fun tearDown() {
        unmockkAll()
    }

    @Test
    fun `manager initialises without cloud project number`() {
        val manager = PlayIntegrityManager(cloudProjectNumber = null)
        assertThat(manager).isNotNull()
    }

    @Test
    fun `manager initialises with cloud project number`() {
        val manager = PlayIntegrityManager(cloudProjectNumber = 123456789L)
        assertThat(manager).isNotNull()
    }

    @Test
    fun `request token returns result with error when Play Services unavailable`() = runTest {
        val manager = PlayIntegrityManager()
        val result = manager.requestIntegrityToken(context)

        assertThat(result).isNotNull()
        assertThat(result.nonce).isNotEmpty()
        assertThat(result.timestampMs).isGreaterThan(0)
        assertThat(result.verdict).isEqualTo(IntegrityVerdict.UNKNOWN)
        assertThat(result.errorMessage).isNotNull()
    }

    @Test
    fun `nonce is unique across requests`() = runTest {
        val manager = PlayIntegrityManager()

        val result1 = manager.requestIntegrityToken(context)
        val result2 = manager.requestIntegrityToken(context)

        assertThat(result1.nonce).isNotEqualTo(result2.nonce)
    }

    @Test
    fun `result timestamp reflects call time`() = runTest {
        val beforeMs = System.currentTimeMillis()
        val manager = PlayIntegrityManager()
        val result = manager.requestIntegrityToken(context)
        val afterMs = System.currentTimeMillis()

        assertThat(result.timestampMs).isAtLeast(beforeMs)
        assertThat(result.timestampMs).isAtMost(afterMs)
    }

    @Test
    fun `integrity verdict enum values are complete`() {
        val verdicts = IntegrityVerdict.entries
        assertThat(verdicts).containsExactly(
            IntegrityVerdict.MEETS_STRONG_INTEGRITY,
            IntegrityVerdict.MEETS_DEVICE_INTEGRITY,
            IntegrityVerdict.MEETS_BASIC_INTEGRITY,
            IntegrityVerdict.FAILED,
            IntegrityVerdict.UNKNOWN
        )
    }
}
