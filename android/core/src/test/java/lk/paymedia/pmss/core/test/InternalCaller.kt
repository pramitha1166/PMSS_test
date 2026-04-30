/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.test

import lk.paymedia.pmss.core.util.InternalCallerCheck

/** Test helper simulating a legitimate in-SDK caller. */
object InternalCaller {
    fun invoke() {
        InternalCallerCheck.assertInternalCaller()
    }
}
