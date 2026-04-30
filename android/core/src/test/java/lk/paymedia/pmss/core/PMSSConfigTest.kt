/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core

import com.google.common.truth.Truth.assertThat
import org.junit.Test

/**
 * Unit tests for [PMSSConfig]'s post-init freeze guard on [PMSSConfig.offlineMode].
 *
 * Covers security finding F10: mutable `offlineMode` after `PMSS.init` allowed
 * an in-process attacker (Frida / reflection / misbehaving integrator code) to
 * flip the SDK into offline mode, disabling config polling and kill-switch
 * delivery. After the fix, `offlineMode` is frozen at the end of `PMSS.init`
 * and later mutation attempts are rejected, logged, and reported as a
 * `CONFIG_TAMPERING` threat event.
 *
 * These tests exercise [PMSSConfig] directly (no `PMSS.init` harness needed) by
 * simulating the init lifecycle: mutate during the "builder" phase, then set
 * `frozen = true`, then assert rejection.
 */
class PMSSConfigTest {

    @Test
    fun `offlineMode set during builder phase is retained after freeze`() {
        val config = PMSSConfig().apply {
            // Simulate PMSS.init { offlineMode = true; ... } DSL block
            offlineMode = true
        }

        // Simulate PMSS.init completing (freezing the config).
        config.frozen = true

        assertThat(config.offlineMode).isTrue()
    }

    @Test
    fun `offlineMode default value is retained through freeze`() {
        val config = PMSSConfig()
        config.frozen = true

        assertThat(config.offlineMode).isFalse()
    }

    @Test
    fun `offlineMode mutation AFTER freeze is rejected and value stays at init-time`() {
        val config = PMSSConfig().apply {
            offlineMode = false
        }
        config.frozen = true

        // Attempt to flip it post-init. The setter must swallow this.
        config.offlineMode = true

        assertThat(config.offlineMode).isFalse()
    }

    @Test
    fun `offlineMode mutation AFTER freeze fires CONFIG_TAMPERING callback with field name`() {
        val reported = mutableListOf<String>()
        val config = PMSSConfig().apply {
            offlineMode = true
        }
        config.frozen = true
        config.tamperingReporter = { fieldName -> reported += fieldName }

        config.offlineMode = false

        assertThat(reported).containsExactly("offlineMode")
        assertThat(config.offlineMode).isTrue() // value unchanged
    }

    @Test
    fun `multiple post-freeze mutation attempts each fire the reporter`() {
        val reported = mutableListOf<String>()
        val config = PMSSConfig()
        config.frozen = true
        config.tamperingReporter = { fieldName -> reported += fieldName }

        config.offlineMode = true
        config.offlineMode = true
        config.offlineMode = false

        assertThat(reported).hasSize(3)
        assertThat(reported.toSet()).containsExactly("offlineMode")
        assertThat(config.offlineMode).isFalse()
    }

    @Test
    fun `reporter that throws does not corrupt setter guard`() {
        val config = PMSSConfig().apply { offlineMode = false }
        config.frozen = true
        config.tamperingReporter = { error("reporter blew up") }

        // The setter must not propagate the exception and the value must
        // remain unchanged even when the reporter misbehaves.
        config.offlineMode = true

        assertThat(config.offlineMode).isFalse()
    }

    @Test
    fun `null reporter does not prevent setter from rejecting writes`() {
        val config = PMSSConfig().apply { offlineMode = true }
        config.frozen = true
        // tamperingReporter is null (never installed).

        config.offlineMode = false

        assertThat(config.offlineMode).isTrue()
    }

    @Test
    fun `reflection-based setter invocation is also blocked by the guard`() {
        // Residual risk: raw backing-field reflection (F12) can still bypass
        // this. But the *setter* — the surface both Frida hooks and Kotlin
        // property-access reflection use — must be guarded.
        val reported = mutableListOf<String>()
        val config = PMSSConfig().apply { offlineMode = false }
        config.frozen = true
        config.tamperingReporter = { reported += it }

        val setter = PMSSConfig::class.java.methods.first {
            it.name == "setOfflineMode" && it.parameterTypes.size == 1
        }
        setter.invoke(config, true)

        assertThat(config.offlineMode).isFalse()
        assertThat(reported).containsExactly("offlineMode")
    }
}
