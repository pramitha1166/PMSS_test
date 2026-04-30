/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.policy

import com.google.common.truth.Truth.assertThat
import lk.paymedia.pmss.core.PMSSModuleType
import lk.paymedia.pmss.core.models.PMSSAction
import lk.paymedia.pmss.core.models.ThreatClass
import org.junit.Test

/**
 * Unit tests for [PolicyEngine], focused on security finding F9:
 *
 * The cooldown branch previously returned [PMSSAction.ALLOW], which let
 * an attacker trigger one spurious detection and then bypass BLOCK/KILL
 * enforcement for the entire cooldown window (commonly 60 minutes).
 *
 * After the fix:
 * - The first detection returns `(configured action, shouldReport=true)`.
 * - Subsequent detections within the cooldown window return the
 *   previously-enforced action with `shouldReport=false`. Enforcement
 *   stays consistent; only telemetry is suppressed.
 * - Detections after the cooldown expires behave like the first
 *   detection again.
 *
 * These tests use [ThreatClass.ROOT_DETECTED] on the `deviceshield`
 * module because it maps to [PMSSAction.BLOCK] — the exact scenario
 * described in the finding (repeated root signals must not be allowed).
 */
class PolicyEngineTest {

    private fun engineWith(cooldownMs: Long): PolicyEngine {
        val policy = PolicyConfig(
            version = 1,
            modules = mapOf(
                "deviceshield" to PolicyConfig.ModulePolicy(
                    enabled = true,
                    threatRules = mapOf(
                        "root_detected" to PolicyConfig.ThreatRule(
                            action = PMSSAction.BLOCK,
                            riskScoreImpact = 30,
                            cooldownMs = cooldownMs
                        )
                    )
                )
            )
        )
        return PolicyEngine().apply { updatePolicy(policy) }
    }

    /** Cold: the first detection must return BLOCK and be reportable. */
    @Test
    fun `cold detection returns BLOCK and shouldReport true`() {
        val engine = engineWith(cooldownMs = 60_000L)

        val decision = engine.evaluate(
            PMSSModuleType.DEVICESHIELD,
            ThreatClass.ROOT_DETECTED
        )

        assertThat(decision.action).isEqualTo(PMSSAction.BLOCK)
        assertThat(decision.shouldReport).isTrue()
    }

    /**
     * In cooldown: the second detection inside the window must still
     * return BLOCK (enforcement consistent) but `shouldReport=false`
     * so the backend is not flooded with duplicates.
     */
    @Test
    fun `detection within cooldown returns last action with shouldReport false`() {
        val engine = engineWith(cooldownMs = 60_000L)

        // Prime the cache by triggering the "cold" path once.
        engine.evaluate(PMSSModuleType.DEVICESHIELD, ThreatClass.ROOT_DETECTED)

        // Second detection inside the 60s cooldown window.
        val decision = engine.evaluate(
            PMSSModuleType.DEVICESHIELD,
            ThreatClass.ROOT_DETECTED
        )

        assertThat(decision.action).isEqualTo(PMSSAction.BLOCK)
        assertThat(decision.shouldReport).isFalse()
    }

    /**
     * After the cooldown expires, the next detection must behave like
     * a cold call again — returning `(BLOCK, shouldReport=true)` — and
     * the cooldown window must restart from that moment.
     */
    @Test
    fun `detection after cooldown expiry returns BLOCK with shouldReport true and resets window`() {
        // 50ms cooldown — short enough to sleep past, long enough that two
        // back-to-back evaluate() calls land inside the new window reliably
        // on slow CI machines (millis-resolution clocks can tick during a
        // sub-ms assert).
        val engine = engineWith(cooldownMs = 50L)

        engine.evaluate(PMSSModuleType.DEVICESHIELD, ThreatClass.ROOT_DETECTED)

        // Wait well past the cooldown window.
        Thread.sleep(100L)

        val post = engine.evaluate(
            PMSSModuleType.DEVICESHIELD,
            ThreatClass.ROOT_DETECTED
        )
        assertThat(post.action).isEqualTo(PMSSAction.BLOCK)
        assertThat(post.shouldReport).isTrue()

        // A third detection immediately after must fall back into cooldown.
        val inWindow = engine.evaluate(
            PMSSModuleType.DEVICESHIELD,
            ThreatClass.ROOT_DETECTED
        )
        assertThat(inWindow.action).isEqualTo(PMSSAction.BLOCK)
        assertThat(inWindow.shouldReport).isFalse()
    }

    /**
     * F9 regression guard. Previously, a single detection would "arm"
     * the cooldown tracker and every subsequent detection within the
     * window would return [PMSSAction.ALLOW] — effectively disabling
     * root enforcement for up to an hour after one root signal.
     *
     * The fix must keep BLOCK in place for the entire window.
     */
    @Test
    fun `attacker cannot bypass BLOCK by arming cooldown with one detection`() {
        val engine = engineWith(cooldownMs = 60 * 60 * 1000L) // 60 minutes

        // Attacker triggers a single root signal to "arm" the cooldown.
        val first = engine.evaluate(
            PMSSModuleType.DEVICESHIELD,
            ThreatClass.ROOT_DETECTED
        )
        assertThat(first.action).isEqualTo(PMSSAction.BLOCK)

        // Every follow-up detection inside the 60-minute window MUST
        // still enforce BLOCK. Critically, it must NOT be ALLOW.
        repeat(5) {
            val subsequent = engine.evaluate(
                PMSSModuleType.DEVICESHIELD,
                ThreatClass.ROOT_DETECTED
            )
            assertThat(subsequent.action).isEqualTo(PMSSAction.BLOCK)
            assertThat(subsequent.action).isNotEqualTo(PMSSAction.ALLOW)
            // Reporting is suppressed in the cooldown, but enforcement holds.
            assertThat(subsequent.shouldReport).isFalse()
        }
    }
}
