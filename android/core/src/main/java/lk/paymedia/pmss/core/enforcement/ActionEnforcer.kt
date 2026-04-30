/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.enforcement

import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.content.Intent
import android.widget.Toast
import lk.paymedia.pmss.core.models.PMSSAction
import lk.paymedia.pmss.core.models.ThreatEvent
import lk.paymedia.pmss.core.`native`.PMSSNative
import lk.paymedia.pmss.core.util.InternalCallerCheck
import lk.paymedia.pmss.core.util.PMSSLogger
import java.lang.ref.WeakReference
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Singleton responsible for enforcing policy actions in response to
 * detected threats.
 *
 * The PMSS policy engine determines what action to take (ALLOW, REPORT,
 * WARN, BLOCK, KILL) for each threat. This class is responsible for
 * actually executing those actions — showing dialogs, blocking the UI,
 * or terminating the process.
 *
 * ## Activity Tracking
 *
 * The enforcer maintains a [WeakReference] to the current foreground
 * [Activity]. This is updated by [PMSS.onResume] and [PMSS.onPause].
 * If no activity is available when a BLOCK/WARN action arrives, the
 * event is queued and enforced as soon as an Activity becomes available
 * via [setCurrentActivity].
 *
 * ## Thread Safety
 *
 * [enforce] must be called on the main thread (enforced by the caller
 * in [EventReporter]). Activity references are managed via weak
 * references to avoid leaks.
 *
 * @see PMSSAction for the action definitions.
 * @see ThreatMessages for user-facing message strings.
 */
object ActionEnforcer {

    private const val TAG = "ActionEnforcer"

    /**
     * Weak reference to the current foreground Activity.
     * Set by [setCurrentActivity], cleared by [clearCurrentActivity].
     */
    private var currentActivityRef: WeakReference<Activity>? = null

    /**
     * Tracks whether a BLOCK screen is already showing to prevent
     * stacking multiple block activities.
     */
    @Volatile
    private var blockScreenActive = false

    /**
     * Tracks whether a WARN dialog is already showing to prevent
     * stacking multiple warning dialogs.
     */
    @Volatile
    private var warnDialogActive = false

    /**
     * Queue of events that arrived before an Activity was available.
     * These are enforced as soon as [setCurrentActivity] is called.
     */
    private val pendingEvents = CopyOnWriteArrayList<ThreatEvent>()

    /**
     * Application context, cached once the SDK calls [attachContext].
     * Used to re-launch [PMSSBlockedActivity] from the native watchdog
     * when no foreground Activity is available.
     */
    @Volatile
    private var appContext: Context? = null

    /**
     * Most recent BLOCK event — stashed so the watchdog can rebuild the
     * intent if the attacker dismisses the block screen.
     */
    @Volatile
    private var lastBlockEvent: ThreatEvent? = null

    /**
     * True once [PMSSNative] has been loaded and we've confirmed the
     * native kill path is reachable. Set by [markNativeAvailable] during
     * SDK init. Used as a feature flag so unit tests that don't load
     * the .so transparently fall back to `Process.killProcess`.
     */
    private val nativeAvailable = AtomicBoolean(false)

    /**
     * True once the watchdog pthread has been started. Latches so a
     * repeated BLOCK enforcement doesn't request additional threads
     * (the native side also guards against double-start).
     */
    private val watchdogStarted = AtomicBoolean(false)

    /**
     * Sets the current foreground Activity reference.
     *
     * Called from [PMSS.onResume] to keep the enforcer aware of
     * which Activity to present UI on. Also processes any pending
     * BLOCK/WARN events that arrived before the Activity was available.
     *
     * @param activity The resumed Activity.
     */
    /**
     * Caches the application context for out-of-Activity enforcement
     * (watchdog re-launch, cold-start re-enforcement). Called once by
     * [lk.paymedia.pmss.core.PMSS.init].
     */
    internal fun attachContext(context: Context) {
        appContext = context.applicationContext
    }

    /**
     * Flag set once `System.loadLibrary("pmss_core")` has succeeded and
     * `PMSSNative.ping()` returned. Gates the native kill path — if the
     * .so is stripped in a unit-test runtime we fall back to the Java
     * `Process.killProcess` call.
     */
    internal fun markNativeAvailable(available: Boolean) {
        nativeAvailable.set(available)
    }

    fun setCurrentActivity(activity: Activity) {
        currentActivityRef = WeakReference(activity)
        blockScreenActive = false
        warnDialogActive = false
        PMSSLogger.d(TAG, "Current activity set: ${activity.javaClass.simpleName}")

        // Enforce any pending events that arrived before the Activity was ready
        processPendingEvents()
    }

    /**
     * Clears the current Activity reference.
     *
     * Called from [PMSS.onPause] to avoid holding stale references.
     */
    fun clearCurrentActivity() {
        currentActivityRef = null
        PMSSLogger.d(TAG, "Current activity cleared")
    }

    /**
     * Returns the currently tracked Activity, or null if none is available
     * or the activity has been garbage collected.
     */
    fun getCurrentActivity(): Activity? = currentActivityRef?.get()

    /**
     * Enforces the action specified in the given [ThreatEvent].
     *
     * This is the primary entry point, called by [EventReporter] after
     * the onThreat callback has fired. Must be called on the main thread.
     *
     * Actions:
     * - **ALLOW / REPORT**: No enforcement needed (already handled by
     *   EventReporter's logging and delivery).
     * - **WARN**: Shows a non-blocking warning dialog. The user can
     *   dismiss it and continue using the app.
     * - **BLOCK**: Launches a full-screen blocking Activity that prevents
     *   the user from continuing. Not dismissable.
     * - **KILL**: Terminates the application process immediately.
     *
     * @param event The threat event containing the action to enforce.
     */
    fun enforce(event: ThreatEvent) {
        when (event.actionTaken) {
            PMSSAction.ALLOW,
            PMSSAction.REPORT -> {
                // No enforcement needed
                PMSSLogger.d(TAG, "Action ${event.actionTaken}: no enforcement for ${event.threatClass}")
            }

            PMSSAction.WARN -> {
                PMSSLogger.i(TAG, "Enforcing WARN for ${event.threatClass}")
                showWarning(event)
            }

            PMSSAction.BLOCK -> {
                PMSSLogger.i(TAG, "Enforcing BLOCK for ${event.threatClass}")
                launchBlockScreen(event)
            }

            PMSSAction.KILL -> {
                PMSSLogger.i(TAG, "Enforcing KILL for ${event.threatClass}")
                killApp(event)
            }
        }
    }

    /**
     * Processes any pending events that were queued while no Activity
     * was available. Called from [setCurrentActivity] on the main thread.
     */
    private fun processPendingEvents() {
        if (pendingEvents.isEmpty()) return

        PMSSLogger.i(TAG, "Processing ${pendingEvents.size} pending enforcement event(s)")

        // Copy and clear to avoid re-processing
        val events = ArrayList(pendingEvents)
        pendingEvents.clear()

        // Find the most severe pending event to enforce
        // Priority: KILL > BLOCK > WARN
        val mostSevere = events.maxByOrNull { event ->
            when (event.actionTaken) {
                PMSSAction.KILL -> 3
                PMSSAction.BLOCK -> 2
                PMSSAction.WARN -> 1
                else -> 0
            }
        }

        if (mostSevere != null) {
            PMSSLogger.i(TAG, "Enforcing pending ${mostSevere.actionTaken} for ${mostSevere.threatClass}")
            enforce(mostSevere)
        }
    }

    /**
     * Shows a warning dialog to the user about the detected threat.
     *
     * The dialog is non-blocking — the user can dismiss it and continue
     * using the app. If no Activity is available, queues the event for
     * later enforcement.
     */
    private fun showWarning(event: ThreatEvent) {
        if (warnDialogActive) {
            PMSSLogger.d(TAG, "Warning dialog already active, skipping")
            return
        }

        val activity = currentActivityRef?.get()
        if (activity == null || activity.isFinishing || activity.isDestroyed) {
            // Queue for enforcement when Activity becomes available
            PMSSLogger.w(TAG, "No activity available for WARN, queueing for later")
            pendingEvents.add(event)
            return
        }

        try {
            warnDialogActive = true
            AlertDialog.Builder(activity)
                .setTitle(ThreatMessages.getWarningTitle(event.threatClass))
                .setMessage(ThreatMessages.getWarningMessage(event.threatClass))
                .setCancelable(false)
                .setPositiveButton("I Understand") { dialog, _ ->
                    warnDialogActive = false
                    dialog.dismiss()
                }
                .setOnDismissListener {
                    warnDialogActive = false
                }
                .show()
        } catch (e: Exception) {
            warnDialogActive = false
            PMSSLogger.e(TAG, "Failed to show warning dialog", e)
        }
    }

    /**
     * Launches the [PMSSBlockedActivity] which covers the screen and
     * prevents the user from continuing to use the app.
     *
     * If no Activity is available, queues the event for enforcement
     * when an Activity becomes available via [setCurrentActivity].
     */
    private fun launchBlockScreen(event: ThreatEvent) {
        if (blockScreenActive) {
            PMSSLogger.d(TAG, "Block screen already active, skipping")
            return
        }

        val activity = currentActivityRef?.get()
        if (activity == null || activity.isFinishing || activity.isDestroyed) {
            // Queue for enforcement when Activity becomes available
            PMSSLogger.w(TAG, "No activity for BLOCK screen, queueing for later")
            pendingEvents.add(event)
            return
        }

        try {
            blockScreenActive = true
            lastBlockEvent = event

            // Persist kill_requested BEFORE launching — even if the
            // attacker force-stops the process mid-flight, the cold-start
            // check in PMSS.init() will re-enforce.
            try {
                EnforcementState.markKillRequested(
                    reason = event.threatClass.name,
                    timestampMs = System.currentTimeMillis()
                )
            } catch (t: Throwable) {
                PMSSLogger.w(TAG, "Failed to persist kill_requested before BLOCK", t)
            }

            activity.startActivity(buildBlockIntent(activity, event))

            // Start the native watchdog so the BLOCK UI cannot be
            // permanently dismissed by the attacker.
            startWatchdogIfNeeded()
        } catch (e: Exception) {
            blockScreenActive = false
            PMSSLogger.e(TAG, "Failed to launch block screen, falling back to KILL", e)
            killApp(event)
        }
    }

    /**
     * Builds the Intent that launches [PMSSBlockedActivity] from any
     * [Context]. Factored out so the native watchdog's re-launch path
     * uses identical flags and extras.
     */
    private fun buildBlockIntent(context: Context, event: ThreatEvent): Intent {
        return Intent(context, PMSSBlockedActivity::class.java).apply {
            putExtra(PMSSBlockedActivity.EXTRA_THREAT_CLASS, event.threatClass.name)
            putExtra(PMSSBlockedActivity.EXTRA_SEVERITY, event.severity.name)
            putExtra(PMSSBlockedActivity.EXTRA_OFFENDER_PKG, event.offenderPkg)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_CLEAR_TOP or
                Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
    }

    /**
     * Spawns the native BLOCK-activity watchdog pthread, once per SDK
     * lifetime. Safe to call repeatedly — the native side additionally
     * guards against double-start.
     */
    private fun startWatchdogIfNeeded() {
        if (!nativeAvailable.get()) return
        if (!watchdogStarted.compareAndSet(false, true)) return
        try {
            PMSSNative.startBlockWatchdog()
            PMSSLogger.d(TAG, "Native BLOCK watchdog started")
        } catch (t: Throwable) {
            // Recoverable — cold-start re-enforcement still covers us.
            watchdogStarted.set(false)
            PMSSLogger.w(TAG, "Failed to start native watchdog", t)
        }
    }

    /**
     * Called from the native watchdog pthread (via [PMSSNative.watchdogTick]).
     *
     * @return 0 = BLOCK UI is foreground, all good.
     *         1 = BLOCK UI was missing, re-launch succeeded.
     *         2 = BLOCK UI was missing, re-launch failed (native side
     *             escalates to nativeKill after 3 consecutive 2s).
     *
     * The method is intentionally permissive on transient conditions
     * (e.g. incoming phone call taking the UI over briefly) — we only
     * return `2` when startActivity itself throws, which indicates
     * active interference rather than a legitimate app transition.
     */
    internal fun onWatchdogTick(): Int {
        val event = lastBlockEvent ?: return 0
        val ctx = appContext ?: return 0

        // Foreground check: if the BLOCK activity is the tracked current
        // activity, the UI is alive. We intentionally do NOT consult
        // ActivityManager.getRunningTasks (deprecated + flaky on newer
        // Android). WeakReference-based tracking plus re-launch-on-miss
        // is sufficient given the persistent kill_requested flag.
        val current = currentActivityRef?.get()
        if (current is PMSSBlockedActivity && !current.isFinishing && !current.isDestroyed) {
            return 0
        }

        // BLOCK UI is not foreground — attempt re-launch from the app
        // context. FLAG_ACTIVITY_NEW_TASK is required when launching
        // from a non-Activity context.
        return try {
            ctx.startActivity(buildBlockIntent(ctx, event))
            PMSSLogger.w(TAG, "BLOCK UI dismissed; watchdog re-launched it")
            1
        } catch (t: Throwable) {
            PMSSLogger.e(TAG, "Watchdog failed to re-launch BLOCK UI", t)
            2
        }
    }

    /**
     * Terminates the application process.
     *
     * Shows a brief Toast message before killing the process so the
     * user has some indication of why the app closed.
     *
     * @param event The threat event that triggered the kill.
     */
    private fun killApp(event: ThreatEvent) {
        PMSSLogger.e(TAG, "KILLING APP due to ${event.threatClass} (${event.severity})")

        // Try to show a brief toast before killing
        try {
            val activity = currentActivityRef?.get()
            val context = activity?.applicationContext ?: activity
            if (context != null) {
                Toast.makeText(
                    context,
                    "Security violation detected. App will close.",
                    Toast.LENGTH_SHORT
                ).show()
            }
        } catch (e: Exception) {
            // Best effort — don't let Toast failure prevent kill
        }

        // Persist kill_requested BEFORE terminating. If the native kill
        // path is somehow stubbed (attacker-installed seccomp filter, or
        // a future Android version that blocks the raw syscall), the
        // cold-start re-enforcement in PMSS.init() will still block
        // the app on next launch.
        try {
            EnforcementState.markKillRequested(
                reason = event.threatClass.name,
                timestampMs = System.currentTimeMillis()
            )
        } catch (t: Throwable) {
            // Best-effort — never block termination on persistence failure.
            PMSSLogger.w(TAG, "Failed to persist kill_requested before KILL", t)
        }

        // F8 — preferred path: raw exit_group syscall inside libpmss_core.so.
        // No main-thread postDelayed: the 500ms window is an attacker-
        // exploitable gap. If the native library is available, we
        // terminate immediately.
        //
        // InternalCallerCheck is enforced here at the Kotlin call site
        // (not on `external fun nativeKill` itself — `PMSSNative` is
        // already `internal`, so visibility is the primary gate).
        if (nativeAvailable.get()) {
            try {
                InternalCallerCheck.assertInternalCaller()
                PMSSNative.nativeKill(1)
                // Unreachable — nativeKill is declared `Nothing`.
            } catch (e: UnsatisfiedLinkError) {
                PMSSLogger.e(TAG, "nativeKill not resolvable; falling back to Process.killProcess", e)
            } catch (e: SecurityException) {
                // InternalCallerCheck rejected us. This should be
                // impossible from within ActionEnforcer itself, but we
                // refuse to silently swallow it.
                PMSSLogger.e(TAG, "InternalCallerCheck blocked nativeKill", e)
            } catch (t: Throwable) {
                PMSSLogger.e(TAG, "nativeKill threw unexpectedly; falling back", t)
            }
        }

        // Fallback: native library unavailable or nativeKill threw.
        // This path remains hookable via Frida but is only reachable on
        // broken builds / unit-test runtimes.
        android.os.Process.killProcess(android.os.Process.myPid())
    }

    /**
     * Resets the enforcer state. Used during SDK shutdown or testing.
     */
    fun reset() {
        currentActivityRef = null
        blockScreenActive = false
        warnDialogActive = false
        pendingEvents.clear()
        lastBlockEvent = null
        // Intentionally do NOT flip nativeAvailable / watchdogStarted —
        // native state survives SDK shutdown (the pthread + .so remain
        // loaded for the life of the process).
    }
}
