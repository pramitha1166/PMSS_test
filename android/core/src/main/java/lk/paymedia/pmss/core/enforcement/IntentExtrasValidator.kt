/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.enforcement

import lk.paymedia.pmss.core.models.ThreatClass

/**
 * Defence-in-depth validator for intent extras consumed by
 * [PMSSBlockedActivity].
 *
 * `PMSSBlockedActivity` is declared with `android:exported="false"`,
 * so in principle the extras can only be set by in-process PMSS code.
 * However, we still validate them strictly to:
 *
 *  1. Guard against future accidental exposure (e.g. a refactor that
 *     flips `exported` to `true` or adds an `<intent-filter>`).
 *  2. Guard against tampering on rooted devices where an attacker
 *     might inject arbitrary strings into a live process.
 *  3. Prevent a spoofed "security warning" with attacker-controlled
 *     threat class or offender package being shown to the user.
 *
 * This class is deliberately framework-free so it can be unit-tested
 * on the JVM without Robolectric.
 */
internal object IntentExtrasValidator {

    /**
     * Valid Android package-name regex. Matches one or more
     * identifier segments separated by dots, each segment starting
     * with an ASCII letter.
     */
    private val PACKAGE_REGEX = Regex(
        "^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)*$"
    )

    /**
     * Maximum accepted length for an offender package string, well
     * above anything a real Android package ever reaches.
     */
    private const val MAX_PKG_LENGTH = 255

    /**
     * Validated result of parsing the incoming intent extras.
     *
     * @property threatClass parsed enum value, or `null` if the raw
     *  extra was absent or unrecognised.
     * @property offenderPkg sanitised package name, or `null` if the
     *  raw extra was absent, malformed, or too long.
     * @property hadInvalidInput `true` when the caller supplied a
     *  non-null extra that failed validation — callers should log
     *  this at WARN as it may indicate tampering.
     */
    data class Validated(
        val threatClass: ThreatClass?,
        val offenderPkg: String?,
        val hadInvalidInput: Boolean
    )

    /**
     * Parse and validate the two untrusted string extras.
     *
     * Unknown threat-class names and malformed package names are
     * silently dropped (replaced with `null`), and [Validated.hadInvalidInput]
     * is set so the caller can emit a defensive log line. The
     * activity UI must fall back to a generic "security threat
     * detected" message whenever the returned values are `null`.
     */
    fun validate(rawThreatClass: String?, rawOffenderPkg: String?): Validated {
        var invalid = false

        val threatClass = if (rawThreatClass.isNullOrEmpty()) {
            null
        } else {
            try {
                ThreatClass.valueOf(rawThreatClass)
            } catch (_: IllegalArgumentException) {
                invalid = true
                null
            }
        }

        val offenderPkg = when {
            rawOffenderPkg.isNullOrEmpty() -> null
            rawOffenderPkg.length > MAX_PKG_LENGTH -> {
                invalid = true
                null
            }
            !PACKAGE_REGEX.matches(rawOffenderPkg) -> {
                invalid = true
                null
            }
            else -> rawOffenderPkg
        }

        return Validated(threatClass, offenderPkg, invalid)
    }
}
