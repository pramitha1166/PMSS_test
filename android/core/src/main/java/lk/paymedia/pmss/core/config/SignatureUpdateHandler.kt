/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.core.config

/**
 * Callback interface for receiving OTA signature updates from the
 * [ConfigManager] poll cycle.
 *
 * Modules that maintain a local signature database (e.g. RATShield)
 * implement this interface and register themselves with ConfigManager
 * so they receive new signatures as soon as they are fetched from
 * the backend.
 *
 * ## Contract
 *
 * - [onSignaturePayload] is invoked on a background (IO) thread.
 * - The raw JSON body has already been HMAC-verified by ConfigManager
 *   before this callback is invoked.
 * - Implementations are responsible for parsing the JSON and applying
 *   the update to their local database.
 *
 * ## Example
 *
 * ```kotlin
 * configManager.signatureUpdateHandler = object : SignatureUpdateHandler {
 *     override fun onSignaturePayload(json: String): Boolean {
 *         val payload = adapter.fromJson(json) ?: return false
 *         return signatureDatabase.applyUpdate(payload)
 *     }
 * }
 * ```
 */
interface SignatureUpdateHandler {

    /**
     * Called when a verified signature payload is fetched from the backend.
     *
     * @param json The raw JSON response body, already HMAC-verified.
     * @return `true` if the update was successfully applied, `false` otherwise.
     */
    fun onSignaturePayload(json: String): Boolean
}
