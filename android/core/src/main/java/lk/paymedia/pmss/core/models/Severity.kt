/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.models

import com.squareup.moshi.Json

/**
 * Severity levels for threat events, ordered from least to most severe.
 *
 * Used in [ThreatEvent] to indicate the impact level of a detected threat.
 * The severity influences the action chosen by the policy engine.
 */
enum class Severity {

    /** Informational event, no immediate security impact. */
    @Json(name = "info")
    INFO,

    /** Low-severity finding, minimal risk. */
    @Json(name = "low")
    LOW,

    /** Medium-severity finding, moderate risk requiring attention. */
    @Json(name = "medium")
    MEDIUM,

    /** High-severity finding, significant risk requiring prompt action. */
    @Json(name = "high")
    HIGH,

    /** Critical-severity finding, immediate risk requiring instant response. */
    @Json(name = "critical")
    CRITICAL
}
