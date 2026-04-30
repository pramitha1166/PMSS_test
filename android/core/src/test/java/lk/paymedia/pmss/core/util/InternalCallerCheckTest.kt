/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.util

import org.junit.Assert.assertThrows
import org.junit.Assert.fail
import org.junit.Test

/**
 * Tests for F12: internal API caller-check guard.
 *
 * The guard inspects stack frame [3] — i.e. the caller of the API
 * that invoked [InternalCallerCheck.assertInternalCaller]. Tests
 * therefore call the guarded APIs themselves (not the guard directly),
 * routing through either an external-package helper or an internal
 * one.
 */
class InternalCallerCheckTest {

    @Test
    fun `internal-package caller of guarded helper is allowed`() {
        try {
            lk.paymedia.pmss.core.test.InternalCaller.invoke()
        } catch (e: SecurityException) {
            fail("Internal caller should be allowed, but got: ${e.message}")
        }
    }

    @Test
    fun `external call to PolicyEngine_updatePolicy throws SecurityException`() {
        val engine = lk.paymedia.pmss.core.policy.PolicyEngine()
        assertThrows(SecurityException::class.java) {
            com.example.external.ExternalCaller.callUpdatePolicy(engine)
        }
    }

    @Test
    fun `external call to KillSwitchVerifier_deactivate throws SecurityException`() {
        val verifier = lk.paymedia.pmss.core.killswitch.KillSwitchVerifier.getInstance()
        assertThrows(SecurityException::class.java) {
            com.example.external.ExternalCaller.callDeactivate(verifier)
        }
    }
}
