/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.models

import com.squareup.moshi.Json

/**
 * Actions that the SDK can take in response to a detected threat.
 *
 * These are ordered from least to most restrictive. The policy engine
 * selects the appropriate action based on the threat class, severity,
 * and the active policy configuration.
 */
enum class PMSSAction {

    /**
     * Allow the operation to proceed. The event is still recorded
     * for audit purposes but no user-facing intervention occurs.
     */
    @Json(name = "allow")
    ALLOW,

    /**
     * Report the event to the backend telemetry service without
     * interrupting the user. Useful for monitoring and analytics.
     */
    @Json(name = "report")
    REPORT,

    /**
     * Display a warning to the user but allow them to continue.
     * The event is reported to the backend.
     */
    @Json(name = "warn")
    WARN,

    /**
     * Block the current operation. The user is notified and the
     * operation is prevented from completing.
     */
    @Json(name = "block")
    BLOCK,

    /**
     * Terminate the application immediately. Reserved for critical
     * threats where continued execution poses unacceptable risk.
     */
    @Json(name = "kill")
    KILL
}
