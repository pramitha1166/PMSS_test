/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.util

internal object InternalCallerCheck {
    /**
     * Verifies the direct caller of an internal API is inside the PMSS SDK.
     * Weak defence (stack-trace based — reflection/Frida can bypass);
     * real hardening is in the native cross-check (F7).
     */
    fun assertInternalCaller() {
        val stack = Thread.currentThread().stackTrace
        // stack[0]=getStackTrace, stack[1]=assertInternalCaller, stack[2]=the API,
        // stack[3]=the caller we care about.
        val caller = stack.getOrNull(3) ?: return
        val cls = caller.className
        if (!cls.startsWith("lk.paymedia.pmss.")) {
            throw SecurityException(
                "Internal PMSS API called from external context: $cls"
            )
        }
    }
}
