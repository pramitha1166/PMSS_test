/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield.detection

import android.os.Build
import android.view.MotionEvent
import android.view.View
import lk.paymedia.pmss.core.util.PMSSLogger
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Detects tapjacking attacks where touch events are obscured by
 * another application's overlay window.
 *
 * Tapjacking works by placing a transparent or semi-transparent
 * overlay over a legitimate app's UI, tricking the user into tapping
 * on hidden elements beneath. Android provides two flags to detect
 * this:
 *
 * - [MotionEvent.FLAG_WINDOW_IS_OBSCURED]: The touch passed through
 *   an overlay window (available since API 9).
 * - [MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED]: Part of the
 *   touch area is obscured (available since API 29).
 *
 * ## Usage
 *
 * Attach a [SecureTouchListener] to sensitive views:
 *
 * ```kotlin
 * val detector = TapjackingDetector()
 * val listener = detector.createSecureTouchListener { result ->
 *     if (result.isObscured) {
 *         // Handle tapjacking detection
 *     }
 * }
 * sensitiveButton.setOnTouchListener(listener)
 * ```
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe. Touch listener callbacks
 * execute on the UI thread.
 */
internal class TapjackingDetector {

    /**
     * Tracks the total number of obscured touch events detected
     * across all registered listeners since the detector was created.
     */
    private val obscuredEventCount = AtomicLong(0)

    /**
     * Tracks the total number of partially obscured touch events
     * detected across all registered listeners.
     */
    private val partiallyObscuredEventCount = AtomicLong(0)

    /**
     * Whether tapjacking has been detected in any listener.
     */
    private val tapjackingDetected = AtomicBoolean(false)

    /**
     * List of all active secure touch listeners for lifecycle management.
     */
    private val activeListeners = CopyOnWriteArrayList<SecureTouchListener>()

    /**
     * Checks a [MotionEvent] for tapjacking indicators.
     *
     * @param event The motion event to check.
     * @return A [TapjackingDetectionResult] indicating whether the
     *     touch event was obscured.
     */
    fun checkTouchEvent(event: MotionEvent): TapjackingDetectionResult {
        val isObscured = (event.flags and MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0

        val isPartiallyObscured = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            (event.flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0
        } else {
            false
        }

        if (isObscured) {
            obscuredEventCount.incrementAndGet()
            tapjackingDetected.set(true)
        }
        if (isPartiallyObscured) {
            partiallyObscuredEventCount.incrementAndGet()
            tapjackingDetected.set(true)
        }

        return TapjackingDetectionResult(
            isObscured = isObscured,
            isPartiallyObscured = isPartiallyObscured,
            eventAction = event.action,
            eventFlags = event.flags,
            timestamp = System.currentTimeMillis()
        )
    }

    /**
     * Creates a [SecureTouchListener] that wraps a view's touch handling
     * with tapjacking detection.
     *
     * The listener checks every touch event for obscured flags and
     * invokes the [onTapjackingDetected] callback when an obscured
     * event is found. If an obscured event is detected, the original
     * touch event is consumed (not passed to the view) to prevent
     * the user from inadvertently interacting with a malicious overlay.
     *
     * @param onTapjackingDetected Callback invoked when tapjacking is
     *     detected. Called on the UI thread.
     * @return A [View.OnTouchListener] that provides tapjacking protection.
     */
    fun createSecureTouchListener(
        onTapjackingDetected: (TapjackingDetectionResult) -> Unit
    ): SecureTouchListener {
        val listener = SecureTouchListener(this, onTapjackingDetected)
        activeListeners.add(listener)
        return listener
    }

    /**
     * Removes a previously created [SecureTouchListener] from tracking.
     *
     * @param listener The listener to remove.
     */
    fun removeSecureTouchListener(listener: SecureTouchListener) {
        activeListeners.remove(listener)
    }

    /**
     * Removes all active secure touch listeners.
     */
    fun clearAllListeners() {
        activeListeners.clear()
    }

    /**
     * Returns `true` if tapjacking has been detected at any point
     * since the detector was created.
     */
    fun wasTapjackingDetected(): Boolean = tapjackingDetected.get()

    /**
     * Returns the total number of fully obscured touch events detected.
     */
    fun getObscuredEventCount(): Long = obscuredEventCount.get()

    /**
     * Returns the total number of partially obscured touch events detected.
     */
    fun getPartiallyObscuredEventCount(): Long = partiallyObscuredEventCount.get()

    /**
     * Resets all detection counters and state.
     */
    fun reset() {
        obscuredEventCount.set(0)
        partiallyObscuredEventCount.set(0)
        tapjackingDetected.set(false)
    }

    /**
     * A [View.OnTouchListener] that checks for tapjacking before
     * allowing touch events to proceed.
     *
     * When an obscured touch event is detected, the event is consumed
     * (returns `true` from [onTouch]) to prevent the action, and the
     * [onTapjackingDetected] callback is invoked.
     *
     * @property detector The parent [TapjackingDetector] instance.
     * @property onTapjackingDetected Callback for tapjacking events.
     */
    class SecureTouchListener(
        private val detector: TapjackingDetector,
        private val onTapjackingDetected: (TapjackingDetectionResult) -> Unit
    ) : View.OnTouchListener {

        @Volatile
        private var enabled = true

        /**
         * Enables or disables this listener's tapjacking protection.
         * When disabled, touch events pass through without checking.
         *
         * @param enable `true` to enable protection, `false` to disable.
         */
        fun setEnabled(enable: Boolean) {
            enabled = enable
        }

        /**
         * @return `true` if this listener is currently enabled.
         */
        fun isEnabled(): Boolean = enabled

        override fun onTouch(view: View, event: MotionEvent): Boolean {
            if (!enabled) {
                return false
            }

            val result = detector.checkTouchEvent(event)

            if (result.isObscured || result.isPartiallyObscured) {
                PMSSLogger.w(TAG, "Tapjacking detected on view ${view.id}: " +
                    "obscured=${result.isObscured}, partial=${result.isPartiallyObscured}")

                try {
                    onTapjackingDetected(result)
                } catch (e: Exception) {
                    PMSSLogger.e(TAG, "Error in tapjacking callback", e)
                }

                // Consume the event to prevent the tap from reaching the view
                return true
            }

            // Allow the touch event to proceed normally
            return false
        }
    }

    /**
     * Result of a tapjacking detection check on a single touch event.
     *
     * @property isObscured `true` if the touch passed through a
     *     fully obscuring overlay window.
     * @property isPartiallyObscured `true` if part of the touch area
     *     is covered by an overlay (API 29+ only).
     * @property eventAction The action type of the motion event
     *     (e.g., ACTION_DOWN, ACTION_UP).
     * @property eventFlags The raw flags from the motion event.
     * @property timestamp Millisecond timestamp of the detection.
     */
    data class TapjackingDetectionResult(
        val isObscured: Boolean,
        val isPartiallyObscured: Boolean,
        val eventAction: Int,
        val eventFlags: Int,
        val timestamp: Long
    )

    companion object {
        private const val TAG = "TapjackingDetector"
    }
}
