/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core

import android.app.Activity
import android.content.Context

/**
 * Base interface that all PMSS security modules must implement.
 *
 * Each module provides a specific security capability (e.g., overlay detection,
 * root detection, biometric verification). Modules are registered with the
 * [PMSS] singleton and managed through a unified lifecycle.
 *
 * ## Lifecycle
 *
 * 1. [initialize] is called once during SDK setup with the application context
 *    and configuration.
 * 2. [start] begins the module's security monitoring.
 * 3. [onResume] / [onPause] are forwarded from the host activity for
 *    activity-aware modules.
 * 4. [stop] halts monitoring (may be restarted).
 * 5. [onDestroy] performs final cleanup when the activity is destroyed.
 *
 * ## Implementation Notes
 *
 * - Modules must be thread-safe.
 * - Long-running operations should use coroutines, not block the calling thread.
 * - Modules should report threats via [lk.paymedia.pmss.core.event.EventReporter].
 */
interface PMSSModule {

    /**
     * The type identifier for this module, used for registration,
     * policy lookup, and event attribution.
     */
    val moduleType: PMSSModuleType

    /**
     * Initializes the module with the application context and SDK configuration.
     *
     * Called exactly once during [PMSS.init]. The module should perform
     * any one-time setup here (allocate resources, read configuration,
     * prepare detection engines).
     *
     * @param context The application [Context] (not an Activity context).
     * @param config The SDK configuration containing module-specific settings.
     */
    fun initialize(context: Context, config: PMSSConfig)

    /**
     * Starts the module's security monitoring.
     *
     * Called after [initialize]. The module should begin its detection
     * and monitoring activities. This method may be called multiple
     * times if the module is stopped and restarted.
     */
    fun start()

    /**
     * Stops the module's security monitoring.
     *
     * The module should cease all detection activities and release
     * transient resources. The module may be restarted via [start].
     */
    fun stop()

    /**
     * Returns whether the module is currently running and monitoring.
     *
     * @return `true` if the module has been started and not yet stopped.
     */
    fun isRunning(): Boolean

    /**
     * Called when the host activity resumes.
     *
     * Activity-aware modules (e.g., OverlayShield) should use this
     * to re-enable detection that requires a foreground activity.
     *
     * @param activity The resumed [Activity].
     */
    fun onResume(activity: Activity)

    /**
     * Called when the host activity pauses.
     *
     * Activity-aware modules should use this to suspend detection
     * that is only relevant while the activity is in the foreground.
     *
     * @param activity The paused [Activity].
     */
    fun onPause(activity: Activity)

    /**
     * Called when the host activity is destroyed.
     *
     * Modules should release any activity-scoped resources here.
     *
     * @param activity The destroyed [Activity].
     */
    fun onDestroy(activity: Activity)
}
