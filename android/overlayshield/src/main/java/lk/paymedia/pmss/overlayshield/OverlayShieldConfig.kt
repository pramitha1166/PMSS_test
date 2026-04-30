/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.overlayshield

/**
 * Configuration for the OverlayShield module.
 *
 * Controls which detectors are enabled, trusted packages, and
 * detection intervals. Built via the DSL-style [Builder].
 *
 * ## Usage
 *
 * ```kotlin
 * val config = OverlayShieldConfig.Builder()
 *     .enableTapjackingProtection(true)
 *     .enableScreenRecordingDetection(true)
 *     .addTrustedAccessibilityPackage("com.google.android.marvin.talkback")
 *     .addTrustedKeyboardPackage("com.google.android.inputmethod.latin")
 *     .detectionIntervalMs(2000L)
 *     .build()
 * ```
 *
 * @property trustedAccessibilityPackages Set of package names for
 *     accessibility services that should not trigger alerts.
 * @property trustedKeyboardPackages Set of package names for keyboards
 *     that should not trigger alerts.
 * @property enableTapjackingProtection Whether the tapjacking detector
 *     is active. Defaults to `true`.
 * @property enableScreenRecordingDetection Whether the screen recording
 *     detector is active. Defaults to `true`.
 * @property enableOverlayDetection Whether the overlay window detector
 *     is active. Defaults to `true`.
 * @property enableAccessibilityDetection Whether the accessibility abuse
 *     detector is active. Defaults to `true`.
 * @property enableKeyboardDetection Whether the custom keyboard detector
 *     is active. Defaults to `true`.
 * @property detectionIntervalMs Interval in milliseconds between
 *     periodic detection scans. Defaults to 3000ms.
 * @property clipboardClearDelayMs Delay in milliseconds before
 *     automatically clearing clipboard content from secure fields.
 *     Defaults to 60000ms (60 seconds).
 */
data class OverlayShieldConfig(
    val trustedAccessibilityPackages: Set<String> = DEFAULT_TRUSTED_ACCESSIBILITY,
    val trustedKeyboardPackages: Set<String> = DEFAULT_TRUSTED_KEYBOARDS,
    val enableTapjackingProtection: Boolean = true,
    val enableScreenRecordingDetection: Boolean = true,
    val enableOverlayDetection: Boolean = true,
    val enableAccessibilityDetection: Boolean = true,
    val enableKeyboardDetection: Boolean = true,
    val detectionIntervalMs: Long = DEFAULT_DETECTION_INTERVAL_MS,
    val clipboardClearDelayMs: Long = DEFAULT_CLIPBOARD_CLEAR_DELAY_MS
) {

    /**
     * DSL-style builder for [OverlayShieldConfig].
     */
    class Builder {
        private val trustedAccessibilityPackages = mutableSetOf<String>().apply {
            addAll(DEFAULT_TRUSTED_ACCESSIBILITY)
        }
        private val trustedKeyboardPackages = mutableSetOf<String>().apply {
            addAll(DEFAULT_TRUSTED_KEYBOARDS)
        }
        private var enableTapjackingProtection = true
        private var enableScreenRecordingDetection = true
        private var enableOverlayDetection = true
        private var enableAccessibilityDetection = true
        private var enableKeyboardDetection = true
        private var detectionIntervalMs = DEFAULT_DETECTION_INTERVAL_MS
        private var clipboardClearDelayMs = DEFAULT_CLIPBOARD_CLEAR_DELAY_MS

        /**
         * Adds a package to the trusted accessibility services whitelist.
         *
         * @param packageName The fully qualified package name.
         * @return This builder for chaining.
         */
        fun addTrustedAccessibilityPackage(packageName: String): Builder = apply {
            trustedAccessibilityPackages.add(packageName)
        }

        /**
         * Sets the complete set of trusted accessibility packages,
         * replacing any previously added entries (including defaults).
         *
         * @param packages The set of trusted package names.
         * @return This builder for chaining.
         */
        fun trustedAccessibilityPackages(packages: Set<String>): Builder = apply {
            trustedAccessibilityPackages.clear()
            trustedAccessibilityPackages.addAll(packages)
        }

        /**
         * Adds a package to the trusted keyboards whitelist.
         *
         * @param packageName The fully qualified package name.
         * @return This builder for chaining.
         */
        fun addTrustedKeyboardPackage(packageName: String): Builder = apply {
            trustedKeyboardPackages.add(packageName)
        }

        /**
         * Sets the complete set of trusted keyboard packages,
         * replacing any previously added entries (including defaults).
         *
         * @param packages The set of trusted package names.
         * @return This builder for chaining.
         */
        fun trustedKeyboardPackages(packages: Set<String>): Builder = apply {
            trustedKeyboardPackages.clear()
            trustedKeyboardPackages.addAll(packages)
        }

        /**
         * Enables or disables tapjacking detection.
         *
         * @param enabled `true` to enable (default), `false` to disable.
         * @return This builder for chaining.
         */
        fun enableTapjackingProtection(enabled: Boolean): Builder = apply {
            this.enableTapjackingProtection = enabled
        }

        /**
         * Enables or disables screen recording detection.
         *
         * @param enabled `true` to enable (default), `false` to disable.
         * @return This builder for chaining.
         */
        fun enableScreenRecordingDetection(enabled: Boolean): Builder = apply {
            this.enableScreenRecordingDetection = enabled
        }

        /**
         * Enables or disables overlay window detection.
         *
         * @param enabled `true` to enable (default), `false` to disable.
         * @return This builder for chaining.
         */
        fun enableOverlayDetection(enabled: Boolean): Builder = apply {
            this.enableOverlayDetection = enabled
        }

        /**
         * Enables or disables accessibility abuse detection.
         *
         * @param enabled `true` to enable (default), `false` to disable.
         * @return This builder for chaining.
         */
        fun enableAccessibilityDetection(enabled: Boolean): Builder = apply {
            this.enableAccessibilityDetection = enabled
        }

        /**
         * Enables or disables custom keyboard detection.
         *
         * @param enabled `true` to enable (default), `false` to disable.
         * @return This builder for chaining.
         */
        fun enableKeyboardDetection(enabled: Boolean): Builder = apply {
            this.enableKeyboardDetection = enabled
        }

        /**
         * Sets the interval between periodic detection scans.
         *
         * @param intervalMs Interval in milliseconds. Must be at least 500ms.
         * @return This builder for chaining.
         * @throws IllegalArgumentException if intervalMs is less than 500.
         */
        fun detectionIntervalMs(intervalMs: Long): Builder = apply {
            require(intervalMs >= MIN_DETECTION_INTERVAL_MS) {
                "detectionIntervalMs must be at least ${MIN_DETECTION_INTERVAL_MS}ms, was: $intervalMs"
            }
            this.detectionIntervalMs = intervalMs
        }

        /**
         * Sets the delay before automatically clearing clipboard content
         * from secure input fields.
         *
         * @param delayMs Delay in milliseconds. Must be at least 5000ms.
         * @return This builder for chaining.
         * @throws IllegalArgumentException if delayMs is less than 5000.
         */
        fun clipboardClearDelayMs(delayMs: Long): Builder = apply {
            require(delayMs >= MIN_CLIPBOARD_CLEAR_DELAY_MS) {
                "clipboardClearDelayMs must be at least ${MIN_CLIPBOARD_CLEAR_DELAY_MS}ms, was: $delayMs"
            }
            this.clipboardClearDelayMs = delayMs
        }

        /**
         * Builds an immutable [OverlayShieldConfig] from the current
         * builder state.
         *
         * @return The constructed configuration.
         */
        fun build(): OverlayShieldConfig = OverlayShieldConfig(
            trustedAccessibilityPackages = trustedAccessibilityPackages.toSet(),
            trustedKeyboardPackages = trustedKeyboardPackages.toSet(),
            enableTapjackingProtection = enableTapjackingProtection,
            enableScreenRecordingDetection = enableScreenRecordingDetection,
            enableOverlayDetection = enableOverlayDetection,
            enableAccessibilityDetection = enableAccessibilityDetection,
            enableKeyboardDetection = enableKeyboardDetection,
            detectionIntervalMs = detectionIntervalMs,
            clipboardClearDelayMs = clipboardClearDelayMs
        )
    }

    companion object {

        /** Minimum allowed detection interval. */
        internal const val MIN_DETECTION_INTERVAL_MS = 500L

        /** Minimum allowed clipboard clear delay. */
        internal const val MIN_CLIPBOARD_CLEAR_DELAY_MS = 5_000L

        /** Default detection interval (3 seconds). */
        internal const val DEFAULT_DETECTION_INTERVAL_MS = 3_000L

        /** Default clipboard clear delay (60 seconds). */
        internal const val DEFAULT_CLIPBOARD_CLEAR_DELAY_MS = 60_000L

        /**
         * Default trusted accessibility services.
         *
         * These are well-known accessibility services from Google,
         * OEM vendors, and reputable password managers / productivity
         * tools that legitimately use the accessibility API.
         */
        val DEFAULT_TRUSTED_ACCESSIBILITY: Set<String> = setOf(
            // Google / AOSP accessibility
            "com.google.android.marvin.talkback",
            "com.google.android.accessibility.switchaccess",
            "com.google.android.accessibility.soundamplifier",
            "com.google.android.accessibility.voiceaccess",
            "com.android.talkback",
            // Samsung accessibility
            "com.samsung.accessibility",
            "com.samsung.android.accessibility.talkback",
            "com.samsung.android.visionars",
            // Password managers (legitimately use a11y for autofill)
            "com.onepassword.android",               // 1Password
            "com.agilebits.onepassword",              // 1Password (older)
            "com.lastpass.lpandroid",                 // LastPass
            "com.x8bit.bitwarden",                    // Bitwarden
            "keepass2android.keepass2android",         // KeePass2Android
            "com.keepassdroid",                        // KeePassDroid
            "com.kunzisoft.keepass.free",              // KeePassDX
            "com.dashlane",                            // Dashlane
            "com.enpass.android",                      // Enpass
            "org.nickvs.keepass.libre",                // KeePass Libre
            "com.nordpass.android.app.password.manager", // NordPass
            // Other legitimate a11y users
            "com.google.android.apps.accessibility.voiceaccess",
            "com.samsung.android.accessibility.vision.filtercolor"
        )

        /**
         * Default trusted keyboard packages.
         *
         * These are well-known, system-provided or major vendor
         * keyboards that are considered safe. Includes popular
         * third-party keyboards from reputable publishers.
         */
        val DEFAULT_TRUSTED_KEYBOARDS: Set<String> = setOf(
            // Google / AOSP
            "com.google.android.inputmethod.latin",
            "com.android.inputmethod.latin",
            // Samsung
            "com.samsung.android.honeyboard",
            "com.sec.android.inputmethod",
            // Other OEMs
            "com.lge.ime",
            "com.huawei.inputmethod.hwime",
            "com.oppo.inputmethod",
            "com.coloros.inputmethod",
            "com.miui.inputmethod",
            "com.baidu.input",
            "com.vivo.ime",
            "com.meizu.flyme.input",
            "com.asus.ime",
            "com.sony.inputmethod",
            // Popular third-party keyboards
            "com.touchtype.swiftkey",       // Microsoft SwiftKey
            "com.grammarly.android.keyboard", // Grammarly
            "com.fleksy.keyboard",           // Fleksy
            "com.anysoftkeyboard", // AnySoftKeyboard (open source)
            "org.futo.voiceinput",  // FUTO Keyboard
            "rkr.simplekeyboard",  // Simple Keyboard
            "dev.patrickgold.florisboard" // FlorisBoard (open source)
        )

        /**
         * Returns a default configuration with all detectors enabled
         * and default trusted packages.
         */
        fun default(): OverlayShieldConfig = OverlayShieldConfig()
    }
}
