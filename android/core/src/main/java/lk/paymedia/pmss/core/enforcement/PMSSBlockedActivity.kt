/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.enforcement

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import lk.paymedia.pmss.core.models.ThreatClass
import lk.paymedia.pmss.core.util.PMSSLogger

/**
 * Full-screen blocking Activity displayed when a BLOCK action is enforced.
 *
 * This Activity prevents the user from continuing to use the application
 * when a serious threat has been detected. It is not dismissable — the
 * back button is disabled and the only option is to close the app.
 *
 * ## Layout
 *
 * The layout is built entirely in code (no XML resources) to avoid
 * resource merging issues when the SDK is consumed as an AAR. It shows:
 * - A warning icon/header
 * - The threat description (what was detected)
 * - Guidance text (what the user can do)
 * - A "Close App" button that terminates the process
 *
 * ## Registration
 *
 * This Activity must be declared in the core module's AndroidManifest.xml:
 * ```xml
 * <activity
 *     android:name=".enforcement.PMSSBlockedActivity"
 *     android:exported="false"
 *     android:theme="@android:style/Theme.DeviceDefault.NoActionBar" />
 * ```
 */
class PMSSBlockedActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // F8 hardening:
        //  - FLAG_SECURE: suppresses screenshots / screen-recording and
        //    hides the window from non-secure displays. Ensures attacker
        //    cannot OCR the block screen to extract the threat class.
        //  - setShowWhenLocked / setTurnScreenOn: the BLOCK screen must
        //    be visible even when the device is locked so KILL-grade
        //    threats cannot be evaded by locking the screen and later
        //    swiping up to a different task. API 27+ (we minSdk=28, so
        //    the guard is defensive).
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        }

        val rawThreatClass = intent.getStringExtra(EXTRA_THREAT_CLASS)
        val severityName = intent.getStringExtra(EXTRA_SEVERITY)
        val rawOffenderPkg = intent.getStringExtra(EXTRA_OFFENDER_PKG)

        // Defence-in-depth validation. This Activity is declared with
        // android:exported="false", but we still strictly validate the
        // untrusted string extras so that a spoofed launch on a rooted
        // device cannot show attacker-controlled content (see F13).
        val validated = IntentExtrasValidator.validate(rawThreatClass, rawOffenderPkg)
        if (validated.hadInvalidInput) {
            PMSSLogger.w(
                TAG,
                "Ignoring invalid block-screen extras (threat_class/offender_pkg " +
                    "failed validation); falling back to generic message"
            )
        }

        PMSSLogger.i(
            TAG,
            "Block screen displayed for: ${validated.threatClass?.name ?: "UNKNOWN"} ($severityName)"
        )

        setContentView(buildLayout(validated.threatClass, validated.offenderPkg))
    }

    /**
     * Disable back button to prevent dismissing the block screen.
     */
    @Deprecated("Deprecated in API 33")
    override fun onBackPressed() {
        // Intentionally empty — block screen cannot be dismissed
    }

    /**
     * Builds the entire UI layout programmatically.
     */
    private fun buildLayout(threatClass: ThreatClass?, offenderPkg: String?): View {
        val context = this

        val scrollView = ScrollView(context).apply {
            setBackgroundColor(BACKGROUND_COLOR)
            isFillViewport = true
        }

        val rootLayout = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            val horizontalPadding = dpToPx(32)
            val verticalPadding = dpToPx(48)
            setPadding(horizontalPadding, verticalPadding, horizontalPadding, verticalPadding)
        }

        // Warning icon (shield with X)
        val iconView = TextView(context).apply {
            text = SHIELD_ICON
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 72f)
            gravity = Gravity.CENTER
            setTextColor(ACCENT_COLOR)
        }

        // Title
        val titleView = TextView(context).apply {
            text = "Security Alert"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 28f)
            setTextColor(TITLE_COLOR)
            gravity = Gravity.CENTER
            typeface = Typeface.DEFAULT_BOLD
            val params = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dpToPx(24)
            }
            layoutParams = params
        }

        // Threat description
        val descriptionView = TextView(context).apply {
            text = if (threatClass != null) {
                ThreatMessages.getBlockedMessage(threatClass, offenderPkg)
            } else {
                "A serious security threat has been detected. This app cannot continue running safely."
            }
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            setTextColor(TEXT_COLOR)
            gravity = Gravity.CENTER
            setLineSpacing(0f, 1.4f)
            val params = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dpToPx(24)
            }
            layoutParams = params
        }

        // Guidance text
        val guidanceView = TextView(context).apply {
            text = if (threatClass != null) {
                ThreatMessages.getGuidance(threatClass)
            } else {
                "Please contact support if you believe this is an error."
            }
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTextColor(SUBTEXT_COLOR)
            gravity = Gravity.CENTER
            setLineSpacing(0f, 1.3f)
            val params = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dpToPx(16)
            }
            layoutParams = params
        }

        // Severity badge
        val severityView = TextView(context).apply {
            text = "Severity: ${intent.getStringExtra(EXTRA_SEVERITY) ?: "HIGH"}"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(ACCENT_COLOR)
            gravity = Gravity.CENTER
            typeface = Typeface.DEFAULT_BOLD
            val params = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dpToPx(24)
            }
            layoutParams = params
        }

        // Close App button
        val closeButton = Button(context).apply {
            text = "Close App"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            setTextColor(Color.WHITE)
            setBackgroundColor(ACCENT_COLOR)
            typeface = Typeface.DEFAULT_BOLD
            isAllCaps = false
            val horizontalPadding = dpToPx(48)
            val verticalPadding = dpToPx(14)
            setPadding(horizontalPadding, verticalPadding, horizontalPadding, verticalPadding)
            val params = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dpToPx(40)
                gravity = Gravity.CENTER_HORIZONTAL
            }
            layoutParams = params

            setOnClickListener {
                PMSSLogger.i(TAG, "User closed app from block screen")
                finishAffinity()
                android.os.Process.killProcess(android.os.Process.myPid())
            }
        }

        // PMSS branding
        val brandingView = TextView(context).apply {
            text = "Protected by PMSS"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setTextColor(SUBTEXT_COLOR)
            gravity = Gravity.CENTER
            val params = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dpToPx(32)
            }
            layoutParams = params
        }

        rootLayout.addView(iconView)
        rootLayout.addView(titleView)
        rootLayout.addView(descriptionView)
        rootLayout.addView(guidanceView)
        rootLayout.addView(severityView)
        rootLayout.addView(closeButton)
        rootLayout.addView(brandingView)

        scrollView.addView(rootLayout)
        return scrollView
    }

    private fun dpToPx(dp: Int): Int {
        return TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            dp.toFloat(),
            resources.displayMetrics
        ).toInt()
    }

    companion object {
        private const val TAG = "PMSSBlockedActivity"

        /** Intent extra key for the threat class name. */
        const val EXTRA_THREAT_CLASS = "pmss_threat_class"

        /** Intent extra key for the severity level. */
        const val EXTRA_SEVERITY = "pmss_severity"

        /** Intent extra key for the offending package name. */
        const val EXTRA_OFFENDER_PKG = "pmss_offender_pkg"

        // UI Colors
        private val BACKGROUND_COLOR = Color.parseColor("#1A1A2E")
        private val TITLE_COLOR = Color.parseColor("#FFFFFF")
        private val TEXT_COLOR = Color.parseColor("#E0E0E0")
        private val SUBTEXT_COLOR = Color.parseColor("#9E9E9E")
        private val ACCENT_COLOR = Color.parseColor("#E53935")

        // Unicode shield icon
        private const val SHIELD_ICON = "\uD83D\uDEE1\uFE0F"
    }
}
