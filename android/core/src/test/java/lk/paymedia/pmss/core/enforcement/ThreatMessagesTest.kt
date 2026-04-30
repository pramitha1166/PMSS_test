/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.enforcement

import com.google.common.truth.Truth.assertThat
import lk.paymedia.pmss.core.models.ThreatClass
import org.junit.Test

/**
 * Unit tests for [ThreatMessages].
 *
 * Ensures every threat class has complete message coverage and that
 * messages are non-empty and meaningful.
 */
class ThreatMessagesTest {

    @Test
    fun `every threat class has a warning title`() {
        for (threatClass in ThreatClass.values()) {
            val title = ThreatMessages.getWarningTitle(threatClass)
            assertThat(title).isNotEmpty()
            assertThat(title.length).isGreaterThan(5)
        }
    }

    @Test
    fun `every threat class has a warning message`() {
        for (threatClass in ThreatClass.values()) {
            val message = ThreatMessages.getWarningMessage(threatClass)
            assertThat(message).isNotEmpty()
            assertThat(message.length).isGreaterThan(20)
        }
    }

    @Test
    fun `every threat class has a blocked message`() {
        for (threatClass in ThreatClass.values()) {
            val message = ThreatMessages.getBlockedMessage(threatClass)
            assertThat(message).isNotEmpty()
            assertThat(message.length).isGreaterThan(20)
        }
    }

    @Test
    fun `every threat class has guidance text`() {
        for (threatClass in ThreatClass.values()) {
            val guidance = ThreatMessages.getGuidance(threatClass)
            assertThat(guidance).isNotEmpty()
            assertThat(guidance.length).isGreaterThan(10)
        }
    }

    @Test
    fun `blocked message includes offender package when provided`() {
        val message = ThreatMessages.getBlockedMessage(
            ThreatClass.KNOWN_RAT_INSTALLED,
            "com.malicious.app"
        )
        assertThat(message).contains("com.malicious.app")
    }

    @Test
    fun `blocked message without offender still works`() {
        val message = ThreatMessages.getBlockedMessage(ThreatClass.KNOWN_RAT_INSTALLED)
        assertThat(message).isNotEmpty()
        assertThat(message).doesNotContain("null")
    }

    @Test
    fun `root detected warning title is descriptive`() {
        val title = ThreatMessages.getWarningTitle(ThreatClass.ROOT_DETECTED)
        assertThat(title).contains("Root")
    }

    @Test
    fun `frida detected guidance mentions removal`() {
        val guidance = ThreatMessages.getGuidance(ThreatClass.FRIDA_DETECTED)
        assertThat(guidance.lowercase()).contains("remove")
    }
}
