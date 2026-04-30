/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.models

import com.squareup.moshi.Json
import com.squareup.moshi.JsonClass
import lk.paymedia.pmss.core.PMSSModuleType
import java.util.UUID

/**
 * Canonical threat event data class matching the PMSS event schema v2.
 *
 * Every threat detected by any PMSS module is represented as a [ThreatEvent].
 * Events are signed with HMAC-SHA256 before transmission to the backend,
 * ensuring integrity and authenticity.
 *
 * Events are immutable once created. The [hmacSha256] field is populated
 * by the [EventReporter] after signing.
 *
 * @property eventId Unique identifier for this event (UUID v4).
 * @property timestamp ISO-8601 timestamp of when the event was generated.
 * @property schemaVersion Schema version for event format compatibility.
 * @property appId Application identifier from the SDK configuration.
 * @property deviceHash Stable device fingerprint hash.
 * @property sessionHash Hash identifying the current session.
 * @property module The PMSS module that generated this event.
 * @property threatClass The specific threat classification.
 * @property severity The severity level of the detected threat.
 * @property actionTaken The action taken by the SDK in response.
 * @property osPlatform Operating system platform (always "android").
 * @property osVersion Android OS version string.
 * @property sdkVersion PMSS SDK version string.
 * @property offenderPkg Package name of the offending application, if applicable.
 * @property riskScore Numeric risk score from 0 (untrusted) to 100 (trusted).
 * @property hmacSha256 HMAC-SHA256 signature over the event payload.
 */
@JsonClass(generateAdapter = true)
data class ThreatEvent(
    @Json(name = "event_id")
    val eventId: String = UUID.randomUUID().toString(),

    @Json(name = "timestamp")
    val timestamp: String,

    @Json(name = "schema_version")
    val schemaVersion: Int = CURRENT_SCHEMA_VERSION,

    @Json(name = "app_id")
    val appId: String,

    @Json(name = "device_hash")
    val deviceHash: String,

    @Json(name = "session_hash")
    val sessionHash: String,

    @Json(name = "module")
    val module: PMSSModuleType,

    @Json(name = "threat_class")
    val threatClass: ThreatClass,

    @Json(name = "severity")
    val severity: Severity,

    @Json(name = "action_taken")
    val actionTaken: PMSSAction,

    @Json(name = "os_platform")
    val osPlatform: String = OS_PLATFORM,

    @Json(name = "os_version")
    val osVersion: String,

    @Json(name = "sdk_version")
    val sdkVersion: String,

    @Json(name = "offender_pkg")
    val offenderPkg: String? = null,

    @Json(name = "risk_score")
    val riskScore: Int,

    @Json(name = "hmac_sha256")
    val hmacSha256: String = ""
) {

    init {
        require(riskScore in 0..100) {
            "riskScore must be between 0 and 100, was: $riskScore"
        }
    }

    /**
     * Returns a copy of this event with the HMAC signature populated.
     *
     * @param signature The computed HMAC-SHA256 hex string.
     * @return A new [ThreatEvent] with the signature field set.
     */
    fun withSignature(signature: String): ThreatEvent {
        return copy(hmacSha256 = signature)
    }

    /**
     * Generates the canonical payload string used for HMAC signing.
     *
     * The payload is a deterministic concatenation of all fields
     * (excluding [hmacSha256]) to ensure consistent signature
     * computation across client and server.
     *
     * @return The canonical string representation for signing.
     */
    fun toSignablePayload(): String {
        return buildString {
            append(eventId)
            append(timestamp)
            append(schemaVersion)
            append(appId)
            append(deviceHash)
            append(sessionHash)
            append(module.name)
            append(threatClass.name)
            append(severity.name)
            append(actionTaken.name)
            append(osPlatform)
            append(osVersion)
            append(sdkVersion)
            append(offenderPkg.orEmpty())
            append(riskScore)
        }
    }

    companion object {
        /** Current event schema version. */
        const val CURRENT_SCHEMA_VERSION = 2

        /** Platform identifier for Android. */
        const val OS_PLATFORM = "android"
    }
}
