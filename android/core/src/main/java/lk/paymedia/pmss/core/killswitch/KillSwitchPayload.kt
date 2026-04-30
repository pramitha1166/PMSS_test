/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 *
 * Remote enforcement kill switch with ECDSA-P256 signature verification.
 *
 * SECURITY: The payload must be signed with an offline ECDSA-P256 private key.
 * The SDK embeds the corresponding public key at build time. Even if the backend
 * is fully compromised, an attacker cannot forge a valid kill switch payload.
 */

package lk.paymedia.pmss.core.killswitch

import com.squareup.moshi.Json
import com.squareup.moshi.JsonClass

/**
 * A signed kill switch payload received from the backend.
 *
 * ## Security Properties
 * - Signed with ECDSA-P256 using an offline private key
 * - Time-bounded: mandatory [expiresAt] with max TTL of 72 hours
 * - Version-scoped: targets specific SDK version ranges
 * - App-scoped: targets a specific [appId]
 * - Action: only downgrades enforcement, never disables detection
 */
@JsonClass(generateAdapter = true)
data class KillSwitchPayload(
    val action: String,
    @Json(name = "app_id") val appId: String,
    @Json(name = "sdk_versions") val sdkVersions: String,
    @Json(name = "issued_at") val issuedAt: String,
    @Json(name = "expires_at") val expiresAt: String,
    val nonce: String,
    val reason: String
)

/**
 * A kill switch payload with its ECDSA signature.
 */
@JsonClass(generateAdapter = true)
data class SignedKillSwitch(
    val payload: String,
    val signature: String
)
