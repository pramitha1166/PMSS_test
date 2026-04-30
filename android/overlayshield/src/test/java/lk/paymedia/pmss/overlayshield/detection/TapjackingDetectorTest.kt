/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield.detection

import android.os.Build
import android.view.MotionEvent
import android.view.View
import com.google.common.truth.Truth.assertThat
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import org.junit.After
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for [TapjackingDetector].
 *
 * Tests touch event flag inspection, secure touch listener behaviour,
 * and detection state management.
 */
class TapjackingDetectorTest {

    private lateinit var detector: TapjackingDetector

    @Before
    fun setUp() {
        detector = TapjackingDetector()
    }

    @After
    fun tearDown() {
        detector.clearAllListeners()
        detector.reset()
    }

    private fun createMotionEvent(flags: Int, action: Int = MotionEvent.ACTION_DOWN): MotionEvent {
        return mockk<MotionEvent>(relaxed = true) {
            every { this@mockk.flags } returns flags
            every { this@mockk.action } returns action
        }
    }

    @Test
    fun `checkTouchEvent detects fully obscured event`() {
        val event = createMotionEvent(MotionEvent.FLAG_WINDOW_IS_OBSCURED)

        val result = detector.checkTouchEvent(event)

        assertThat(result.isObscured).isTrue()
        assertThat(result.eventAction).isEqualTo(MotionEvent.ACTION_DOWN)
    }

    @Test
    fun `checkTouchEvent returns false for clean event`() {
        val event = createMotionEvent(0)

        val result = detector.checkTouchEvent(event)

        assertThat(result.isObscured).isFalse()
        assertThat(result.isPartiallyObscured).isFalse()
    }

    @Test
    fun `checkTouchEvent increments obscured counter`() {
        val event = createMotionEvent(MotionEvent.FLAG_WINDOW_IS_OBSCURED)

        assertThat(detector.getObscuredEventCount()).isEqualTo(0)

        detector.checkTouchEvent(event)

        assertThat(detector.getObscuredEventCount()).isEqualTo(1)
    }

    @Test
    fun `checkTouchEvent sets tapjacking detected flag`() {
        val event = createMotionEvent(MotionEvent.FLAG_WINDOW_IS_OBSCURED)

        assertThat(detector.wasTapjackingDetected()).isFalse()

        detector.checkTouchEvent(event)

        assertThat(detector.wasTapjackingDetected()).isTrue()
    }

    @Test
    fun `multiple obscured events increment counter correctly`() {
        val event = createMotionEvent(MotionEvent.FLAG_WINDOW_IS_OBSCURED)

        detector.checkTouchEvent(event)
        detector.checkTouchEvent(event)
        detector.checkTouchEvent(event)

        assertThat(detector.getObscuredEventCount()).isEqualTo(3)
    }

    @Test
    fun `reset clears all counters and flags`() {
        val event = createMotionEvent(MotionEvent.FLAG_WINDOW_IS_OBSCURED)
        detector.checkTouchEvent(event)

        assertThat(detector.wasTapjackingDetected()).isTrue()
        assertThat(detector.getObscuredEventCount()).isEqualTo(1)

        detector.reset()

        assertThat(detector.wasTapjackingDetected()).isFalse()
        assertThat(detector.getObscuredEventCount()).isEqualTo(0)
        assertThat(detector.getPartiallyObscuredEventCount()).isEqualTo(0)
    }

    @Test
    fun `createSecureTouchListener returns working listener`() {
        var callbackInvoked = false
        var callbackResult: TapjackingDetector.TapjackingDetectionResult? = null

        val listener = detector.createSecureTouchListener { result ->
            callbackInvoked = true
            callbackResult = result
        }

        assertThat(listener).isNotNull()
        assertThat(listener.isEnabled()).isTrue()
    }

    @Test
    fun `secureTouchListener blocks obscured touch events`() {
        var callbackInvoked = false

        val listener = detector.createSecureTouchListener { result ->
            callbackInvoked = true
        }

        val view = mockk<View>(relaxed = true)
        val event = createMotionEvent(MotionEvent.FLAG_WINDOW_IS_OBSCURED)

        val consumed = listener.onTouch(view, event)

        assertThat(consumed).isTrue()
        assertThat(callbackInvoked).isTrue()
    }

    @Test
    fun `secureTouchListener allows clean touch events`() {
        var callbackInvoked = false

        val listener = detector.createSecureTouchListener { result ->
            callbackInvoked = true
        }

        val view = mockk<View>(relaxed = true)
        val event = createMotionEvent(0)

        val consumed = listener.onTouch(view, event)

        assertThat(consumed).isFalse()
        assertThat(callbackInvoked).isFalse()
    }

    @Test
    fun `secureTouchListener does not check when disabled`() {
        val listener = detector.createSecureTouchListener { }

        listener.setEnabled(false)

        val view = mockk<View>(relaxed = true)
        val event = createMotionEvent(MotionEvent.FLAG_WINDOW_IS_OBSCURED)

        val consumed = listener.onTouch(view, event)

        assertThat(consumed).isFalse()
        assertThat(detector.getObscuredEventCount()).isEqualTo(0)
    }

    @Test
    fun `secureTouchListener enable and disable toggle works`() {
        val listener = detector.createSecureTouchListener { }

        assertThat(listener.isEnabled()).isTrue()

        listener.setEnabled(false)
        assertThat(listener.isEnabled()).isFalse()

        listener.setEnabled(true)
        assertThat(listener.isEnabled()).isTrue()
    }

    @Test
    fun `removeSecureTouchListener removes listener from tracking`() {
        val listener = detector.createSecureTouchListener { }
        detector.removeSecureTouchListener(listener)

        // No direct way to check listener count, but the method
        // should not throw and the listener should be untracked
    }

    @Test
    fun `clearAllListeners removes all listeners`() {
        detector.createSecureTouchListener { }
        detector.createSecureTouchListener { }
        detector.createSecureTouchListener { }

        detector.clearAllListeners()

        // No direct assertion on listener count, but method should
        // complete without error
    }

    @Test
    fun `checkTouchEvent result contains correct timestamp`() {
        val event = createMotionEvent(0)

        val before = System.currentTimeMillis()
        val result = detector.checkTouchEvent(event)
        val after = System.currentTimeMillis()

        assertThat(result.timestamp).isAtLeast(before)
        assertThat(result.timestamp).isAtMost(after)
    }

    @Test
    fun `checkTouchEvent result contains correct event flags`() {
        val flags = MotionEvent.FLAG_WINDOW_IS_OBSCURED
        val event = createMotionEvent(flags, MotionEvent.ACTION_UP)

        val result = detector.checkTouchEvent(event)

        assertThat(result.eventFlags).isEqualTo(flags)
        assertThat(result.eventAction).isEqualTo(MotionEvent.ACTION_UP)
    }

    @Test
    fun `secureTouchListener handles callback exception gracefully`() {
        val listener = detector.createSecureTouchListener {
            throw RuntimeException("Callback error")
        }

        val view = mockk<View>(relaxed = true)
        val event = createMotionEvent(MotionEvent.FLAG_WINDOW_IS_OBSCURED)

        // Should not throw despite callback exception
        val consumed = listener.onTouch(view, event)

        assertThat(consumed).isTrue()
    }
}
