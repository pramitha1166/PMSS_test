/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.enforcement

import com.google.common.truth.Truth.assertThat
import lk.paymedia.pmss.core.models.ThreatClass
import org.junit.Test

/**
 * Unit tests for [IntentExtrasValidator].
 *
 * Covers the defence-in-depth extras sanitisation applied by
 * `PMSSBlockedActivity` (security finding F13).
 */
class IntentExtrasValidatorTest {

    // ─── Threat class parsing ────────────────────────────────────────

    @Test
    fun `valid threat class name parses to enum`() {
        val result = IntentExtrasValidator.validate("ROOT_DETECTED", null)

        assertThat(result.threatClass).isEqualTo(ThreatClass.ROOT_DETECTED)
        assertThat(result.hadInvalidInput).isFalse()
    }

    @Test
    fun `null threat class is accepted as absent without flagging invalid`() {
        val result = IntentExtrasValidator.validate(null, null)

        assertThat(result.threatClass).isNull()
        assertThat(result.hadInvalidInput).isFalse()
    }

    @Test
    fun `empty threat class is treated as absent`() {
        val result = IntentExtrasValidator.validate("", null)

        assertThat(result.threatClass).isNull()
        assertThat(result.hadInvalidInput).isFalse()
    }

    @Test
    fun `unknown threat class name is rejected and flagged`() {
        val result = IntentExtrasValidator.validate("TOTALLY_FAKE_CLASS", null)

        assertThat(result.threatClass).isNull()
        assertThat(result.hadInvalidInput).isTrue()
    }

    @Test
    fun `lowercase threat class is rejected (enum is case-sensitive)`() {
        val result = IntentExtrasValidator.validate("root_detected", null)

        assertThat(result.threatClass).isNull()
        assertThat(result.hadInvalidInput).isTrue()
    }

    // ─── Offender package parsing ────────────────────────────────────

    @Test
    fun `valid package name is accepted`() {
        val result = IntentExtrasValidator.validate(null, "com.example.app")

        assertThat(result.offenderPkg).isEqualTo("com.example.app")
        assertThat(result.hadInvalidInput).isFalse()
    }

    @Test
    fun `single segment package is accepted`() {
        val result = IntentExtrasValidator.validate(null, "standalone")

        assertThat(result.offenderPkg).isEqualTo("standalone")
        assertThat(result.hadInvalidInput).isFalse()
    }

    @Test
    fun `package with digits and underscores is accepted`() {
        val result = IntentExtrasValidator.validate(null, "com.example_app.v2.service3")

        assertThat(result.offenderPkg).isEqualTo("com.example_app.v2.service3")
        assertThat(result.hadInvalidInput).isFalse()
    }

    @Test
    fun `null package is absent without flagging`() {
        val result = IntentExtrasValidator.validate(null, null)

        assertThat(result.offenderPkg).isNull()
        assertThat(result.hadInvalidInput).isFalse()
    }

    @Test
    fun `empty package is treated as absent`() {
        val result = IntentExtrasValidator.validate(null, "")

        assertThat(result.offenderPkg).isNull()
        assertThat(result.hadInvalidInput).isFalse()
    }

    @Test
    fun `package starting with digit is rejected`() {
        val result = IntentExtrasValidator.validate(null, "1com.example")

        assertThat(result.offenderPkg).isNull()
        assertThat(result.hadInvalidInput).isTrue()
    }

    @Test
    fun `package with segment starting with digit is rejected`() {
        val result = IntentExtrasValidator.validate(null, "com.1example")

        assertThat(result.offenderPkg).isNull()
        assertThat(result.hadInvalidInput).isTrue()
    }

    @Test
    fun `package with trailing dot is rejected`() {
        val result = IntentExtrasValidator.validate(null, "com.example.")

        assertThat(result.offenderPkg).isNull()
        assertThat(result.hadInvalidInput).isTrue()
    }

    @Test
    fun `package with consecutive dots is rejected`() {
        val result = IntentExtrasValidator.validate(null, "com..example")

        assertThat(result.offenderPkg).isNull()
        assertThat(result.hadInvalidInput).isTrue()
    }

    @Test
    fun `package containing shell meta characters is rejected`() {
        val result = IntentExtrasValidator.validate(null, "com.bank\$; rm -rf /")

        assertThat(result.offenderPkg).isNull()
        assertThat(result.hadInvalidInput).isTrue()
    }

    @Test
    fun `package with html injection is rejected`() {
        val result = IntentExtrasValidator.validate(null, "<script>alert(1)</script>")

        assertThat(result.offenderPkg).isNull()
        assertThat(result.hadInvalidInput).isTrue()
    }

    @Test
    fun `excessively long package is rejected`() {
        val huge = "a" + ".abcdef".repeat(60) // > 255 chars
        val result = IntentExtrasValidator.validate(null, huge)

        assertThat(result.offenderPkg).isNull()
        assertThat(result.hadInvalidInput).isTrue()
    }

    // ─── Combined paths ──────────────────────────────────────────────

    @Test
    fun `valid threat class and invalid package flags invalid`() {
        val result = IntentExtrasValidator.validate("ROOT_DETECTED", "!!bad!!")

        assertThat(result.threatClass).isEqualTo(ThreatClass.ROOT_DETECTED)
        assertThat(result.offenderPkg).isNull()
        assertThat(result.hadInvalidInput).isTrue()
    }

    @Test
    fun `spoofed attacker payload is fully scrubbed`() {
        // Simulates an adb-launched intent on a rooted device with
        // attacker-controlled extras.
        val result = IntentExtrasValidator.validate("fake", "com.bank.com; evil")

        assertThat(result.threatClass).isNull()
        assertThat(result.offenderPkg).isNull()
        assertThat(result.hadInvalidInput).isTrue()
    }

    @Test
    fun `both extras absent produces clean result`() {
        val result = IntentExtrasValidator.validate(null, null)

        assertThat(result.threatClass).isNull()
        assertThat(result.offenderPkg).isNull()
        assertThat(result.hadInvalidInput).isFalse()
    }
}
