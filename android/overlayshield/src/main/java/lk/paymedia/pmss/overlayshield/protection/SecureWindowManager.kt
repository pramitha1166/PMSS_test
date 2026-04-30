/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield.protection

import android.app.Activity
import android.os.Build
import android.view.Window
import android.view.WindowManager
import lk.paymedia.pmss.core.util.PMSSLogger
import java.lang.ref.WeakReference
import java.util.concurrent.ConcurrentHashMap

/**
 * Manages secure window flags to prevent screen capture, recording,
 * and overlay attacks on protected activities.
 *
 * ## Features
 *
 * - Applies [WindowManager.LayoutParams.FLAG_SECURE] to prevent
 *   screenshots and screen recording.
 * - Clears recent app thumbnails when secure mode is active.
 * - Tracks which activities have secure flags applied for safe removal.
 *
 * ## Usage
 *
 * ```kotlin
 * // In your Activity:
 * override fun onCreate(savedInstanceState: Bundle?) {
 *     super.onCreate(savedInstanceState)
 *     SecureWindowManager.applySecureFlags(this)
 * }
 *
 * override fun onDestroy() {
 *     SecureWindowManager.removeSecureFlags(this)
 *     super.onDestroy()
 * }
 * ```
 *
 * ## Thread Safety
 *
 * All public methods are thread-safe. Methods that modify window flags
 * must be called from the main thread (UI thread) or the activity's
 * thread. The tracking map uses [ConcurrentHashMap] for safe concurrent
 * access.
 */
object SecureWindowManager {

    private const val TAG = "SecureWindowManager"

    /**
     * Tracks activities with secure flags applied.
     * Key: Activity hash code, Value: WeakReference to Activity.
     */
    private val securedActivities = ConcurrentHashMap<Int, WeakReference<Activity>>()

    /**
     * Applies secure window flags to the given activity.
     *
     * This sets [WindowManager.LayoutParams.FLAG_SECURE] which:
     * - Prevents screenshots of the activity.
     * - Blocks screen recording of the activity's content.
     * - Shows a blank/black area in the recent apps thumbnail.
     * - Prevents content from appearing in screen sharing.
     *
     * This method is idempotent; calling it multiple times on the
     * same activity has no additional effect.
     *
     * @param activity The activity to protect.
     */
    @JvmStatic
    fun applySecureFlags(activity: Activity) {
        try {
            val window = activity.window ?: run {
                PMSSLogger.w(TAG, "Activity window is null, cannot apply secure flags")
                return
            }

            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            securedActivities[System.identityHashCode(activity)] = WeakReference(activity)

            PMSSLogger.i(TAG, "Secure flags applied to ${activity.javaClass.simpleName}")
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to apply secure flags", e)
        }
    }

    /**
     * Removes secure window flags from the given activity.
     *
     * Call this when the activity no longer needs screenshot/recording
     * protection, or in the activity's `onDestroy`.
     *
     * @param activity The activity to unprotect.
     */
    @JvmStatic
    fun removeSecureFlags(activity: Activity) {
        try {
            val window = activity.window ?: return

            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            securedActivities.remove(System.identityHashCode(activity))

            PMSSLogger.i(TAG, "Secure flags removed from ${activity.javaClass.simpleName}")
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to remove secure flags", e)
        }
    }

    /**
     * Checks whether secure flags are currently applied to the
     * given activity.
     *
     * @param activity The activity to check.
     * @return `true` if FLAG_SECURE is set on the activity's window.
     */
    @JvmStatic
    fun hasSecureFlags(activity: Activity): Boolean {
        return try {
            val window = activity.window ?: return false
            val attrs = window.attributes
            (attrs.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to check secure flags", e)
            false
        }
    }

    /**
     * Applies secure flags to the activity and additionally sets
     * the window to be non-touchable through overlays.
     *
     * This provides additional protection against tapjacking by
     * ensuring that overlays cannot receive touch events that pass
     * through to this window.
     *
     * @param activity The activity to protect.
     */
    @JvmStatic
    fun applyFullProtection(activity: Activity) {
        try {
            applySecureFlags(activity)

            val window = activity.window ?: return

            // On API 31+, use setHideOverlayWindows to block overlays entirely
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                window.setHideOverlayWindows(true)
                PMSSLogger.i(TAG, "Overlay windows hidden for ${activity.javaClass.simpleName}")
            }

            PMSSLogger.i(TAG, "Full protection applied to ${activity.javaClass.simpleName}")
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to apply full protection", e)
        }
    }

    /**
     * Removes all protection flags including overlay hiding.
     *
     * @param activity The activity to unprotect.
     */
    @JvmStatic
    fun removeFullProtection(activity: Activity) {
        try {
            removeSecureFlags(activity)

            val window = activity.window ?: return

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                window.setHideOverlayWindows(false)
                PMSSLogger.i(TAG, "Overlay window hiding removed for ${activity.javaClass.simpleName}")
            }

            PMSSLogger.i(TAG, "Full protection removed from ${activity.javaClass.simpleName}")
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Failed to remove full protection", e)
        }
    }

    /**
     * Returns the number of activities currently protected with
     * secure flags.
     *
     * @return The count of secured activities.
     */
    @JvmStatic
    fun getSecuredActivityCount(): Int {
        // Clean up stale weak references
        val staleKeys = securedActivities.entries
            .filter { it.value.get() == null }
            .map { it.key }
        staleKeys.forEach { securedActivities.remove(it) }

        return securedActivities.size
    }

    /**
     * Clears all tracking state. Does not modify any activity's
     * window flags. Primarily used for testing and cleanup.
     */
    @JvmStatic
    internal fun clearTracking() {
        securedActivities.clear()
    }
}
