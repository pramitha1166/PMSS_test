/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package com.example.external

import lk.paymedia.pmss.core.killswitch.KillSwitchVerifier
import lk.paymedia.pmss.core.policy.PolicyConfig
import lk.paymedia.pmss.core.policy.PolicyEngine
import lk.paymedia.pmss.core.util.InternalCallerCheck

/** Test helper simulating an external (non-SDK) caller. */
object ExternalCaller {
    fun invoke() {
        InternalCallerCheck.assertInternalCaller()
    }

    fun callUpdatePolicy(engine: PolicyEngine) {
        engine.updatePolicy(PolicyConfig.default())
    }

    fun callDeactivate(verifier: KillSwitchVerifier) {
        verifier.deactivate()
    }
}
