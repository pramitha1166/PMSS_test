/*
 * Copyright (c) 2024 PayMedia (Pvt) Ltd. All rights reserved.
 * PMSS - PayMedia Mobile Security Suite
 */

package lk.paymedia.pmss.authshield.fido

import android.app.Activity
import android.util.Base64
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CredentialManager as AndroidxCredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import lk.paymedia.pmss.authshield.AuthShieldConfig
import lk.paymedia.pmss.authshield.models.AuthResult
import lk.paymedia.pmss.authshield.models.EnrollFailureReason
import lk.paymedia.pmss.authshield.models.EnrollResult
import lk.paymedia.pmss.authshield.models.FailureReason
import lk.paymedia.pmss.core.util.PMSSLogger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * FIDO2/WebAuthn authenticator using the Android Credential Manager API.
 *
 * Supports both platform authenticators (Android Keystore with biometric
 * verification) and roaming authenticators (FIDO hardware keys via USB/NFC/BLE).
 *
 * ## Credential Creation (Registration)
 *
 * Uses [CreatePublicKeyCredentialRequest] to register a new credential with
 * the FIDO2 relying party. The attestation object is returned to the caller
 * for server-side verification and storage.
 *
 * ## Assertion (Authentication)
 *
 * Uses [GetPublicKeyCredentialOption] to obtain an assertion from the user's
 * credential. The assertion is cryptographically bound to the server challenge
 * and includes the authenticator data and signature.
 *
 * ## Algorithms
 *
 * - **ES256** (ECDSA with P-256 and SHA-256): Preferred, compact keys.
 * - **RS256** (RSASSA-PKCS1-v1_5 with SHA-256): Fallback for compatibility.
 *
 * ## User Verification
 *
 * - `REQUIRED`: For high-value transactions and PSD2 dynamic linking.
 * - `PREFERRED`: For standard login flows.
 * - `DISCOURAGED`: Not used by PMSS (insecure for financial applications).
 *
 * ## Thread Safety
 *
 * All public methods are suspend functions and must be called from a coroutine.
 * The underlying Credential Manager API handles its own threading.
 *
 * @see CredentialManager for local credential metadata storage.
 * @see [lk.paymedia.pmss.authshield.transaction.TransactionSigner] for PSD2 transaction signing.
 */
class FidoAuthenticator {

    private lateinit var config: AuthShieldConfig
    private lateinit var credentialManager: CredentialManager
    private var androidCredentialManager: AndroidxCredentialManager? = null

    /**
     * Initializes the FIDO authenticator with configuration and credential storage.
     *
     * @param config The [AuthShieldConfig] containing FIDO RP settings.
     * @param credentialManager The [CredentialManager] for local credential storage.
     */
    fun initialize(config: AuthShieldConfig, credentialManager: CredentialManager) {
        this.config = config
        this.credentialManager = credentialManager
        PMSSLogger.d(TAG, "FidoAuthenticator initialized (RP: ${config.fidoRpId})")
    }

    /**
     * Registers a new FIDO2 credential for the given user.
     *
     * Invokes the Android Credential Manager to create a public key credential.
     * The platform authenticator (biometric + Android Keystore) is preferred
     * unless a roaming authenticator is explicitly requested.
     *
     * On success, the credential metadata is stored locally via [CredentialManager]
     * and the attestation object is returned for server-side registration.
     *
     * @param activity The host [Activity] for the credential creation UI.
     * @param userId The user identifier (opaque handle) for the credential.
     * @param challenge The server-provided challenge bytes.
     * @param displayName Human-readable display name for the credential.
     * @return [EnrollResult.Success] with credential ID and attestation,
     *   or [EnrollResult.Failure] with a categorised reason.
     */
    suspend fun register(
        activity: Activity,
        userId: String,
        challenge: ByteArray = generateChallenge(),
        displayName: String = userId
    ): EnrollResult = withContext(Dispatchers.Main) {
        try {
            val credManager = getOrCreateCredentialManager(activity)

            val requestJson = buildRegistrationRequestJson(
                userId = userId,
                challenge = challenge,
                displayName = displayName
            )

            val request = CreatePublicKeyCredentialRequest(
                requestJson = requestJson
            )

            val response = credManager.createCredential(activity, request)

            if (response.type != PublicKeyCredential.TYPE_PUBLIC_KEY_CREDENTIAL) {
                return@withContext EnrollResult.Failure(
                    reason = EnrollFailureReason.INTERNAL_ERROR,
                    message = "Unexpected credential type: ${response.type}"
                )
            }

            val publicKeyCredential = response as? PublicKeyCredential
            if (publicKeyCredential == null) {
                return@withContext EnrollResult.Failure(
                    reason = EnrollFailureReason.INTERNAL_ERROR,
                    message = "Failed to cast response to PublicKeyCredential"
                )
            }

            val responseJson = JSONObject(publicKeyCredential.authenticationResponseJson)
            val credentialId = responseJson.optString("id", "")
            val attestationObject = responseJson.optJSONObject("response")
                ?.optString("attestationObject", "") ?: ""

            if (credentialId.isBlank() || attestationObject.isBlank()) {
                return@withContext EnrollResult.Failure(
                    reason = EnrollFailureReason.INTERNAL_ERROR,
                    message = "Missing credential ID or attestation in response"
                )
            }

            val credentialIdBytes = Base64.decode(
                credentialId.urlSafeToStandard(),
                Base64.NO_WRAP
            )
            val attestationBytes = Base64.decode(
                attestationObject.urlSafeToStandard(),
                Base64.NO_WRAP
            )

            // Store credential metadata locally
            val record = CredentialRecord(
                credentialIdBase64 = Base64.encodeToString(credentialIdBytes, Base64.NO_WRAP),
                publicKeyBase64 = "",
                signCount = 0L,
                userIdBase64 = Base64.encodeToString(
                    userId.toByteArray(Charsets.UTF_8),
                    Base64.NO_WRAP
                ),
                rpId = config.fidoRpId,
                createdAt = generateIsoTimestamp()
            )
            credentialManager.store(record)

            PMSSLogger.i(TAG, "FIDO registration successful for user: $userId")

            EnrollResult.Success(
                credentialId = credentialIdBytes,
                attestation = attestationBytes
            )
        } catch (e: CreateCredentialCancellationException) {
            PMSSLogger.d(TAG, "FIDO registration cancelled by user")
            EnrollResult.Failure(
                reason = EnrollFailureReason.USER_CANCELLED,
                message = "Registration cancelled by user",
                cause = e
            )
        } catch (e: CreateCredentialException) {
            PMSSLogger.e(TAG, "FIDO registration failed", e)
            val reason = mapCreateExceptionToReason(e)
            EnrollResult.Failure(
                reason = reason,
                message = "Registration failed: ${e.message}",
                cause = e
            )
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Unexpected error during FIDO registration", e)
            EnrollResult.Failure(
                reason = EnrollFailureReason.INTERNAL_ERROR,
                message = "Unexpected error: ${e.message}",
                cause = e
            )
        }
    }

    /**
     * Authenticates the user with an existing FIDO2 credential.
     *
     * Invokes the Android Credential Manager to obtain an assertion using
     * the user's registered credential. The assertion includes the authenticator
     * data and a signature over the server challenge.
     *
     * @param activity The host [Activity] for the assertion UI.
     * @param challenge The server-provided challenge bytes.
     * @param uvRequired Whether user verification (biometric/PIN) is required.
     * @param allowedCredentials Optional list of allowed credential IDs.
     *   If empty, all registered credentials are eligible (discoverable flow).
     * @return [AuthResult.Success] with the assertion data,
     *   or [AuthResult.Failure] with a categorised reason.
     */
    suspend fun authenticate(
        activity: Activity,
        challenge: ByteArray,
        uvRequired: Boolean = true,
        allowedCredentials: List<ByteArray> = emptyList()
    ): AuthResult = withContext(Dispatchers.Main) {
        try {
            val credManager = getOrCreateCredentialManager(activity)

            val requestJson = buildAuthenticationRequestJson(
                challenge = challenge,
                uvRequired = uvRequired,
                allowedCredentials = allowedCredentials
            )

            val option = GetPublicKeyCredentialOption(
                requestJson = requestJson
            )

            val request = GetCredentialRequest(listOf(option))
            val response = credManager.getCredential(activity, request)

            val credential = response.credential
            if (credential.type != PublicKeyCredential.TYPE_PUBLIC_KEY_CREDENTIAL) {
                return@withContext AuthResult.Failure(
                    reason = FailureReason.INTERNAL_ERROR,
                    message = "Unexpected credential type: ${credential.type}"
                )
            }

            val publicKeyCredential = credential as? PublicKeyCredential
            if (publicKeyCredential == null) {
                return@withContext AuthResult.Failure(
                    reason = FailureReason.INTERNAL_ERROR,
                    message = "Failed to cast to PublicKeyCredential"
                )
            }

            val responseJson = JSONObject(publicKeyCredential.authenticationResponseJson)
            val credentialId = responseJson.optString("id", "")
            val responseObj = responseJson.optJSONObject("response")
            val authenticatorData = responseObj?.optString("authenticatorData", "") ?: ""
            val signature = responseObj?.optString("signature", "") ?: ""
            val userHandle = responseObj?.optString("userHandle", "")

            if (credentialId.isBlank() || signature.isBlank()) {
                return@withContext AuthResult.Failure(
                    reason = FailureReason.INTERNAL_ERROR,
                    message = "Missing credential ID or signature in response"
                )
            }

            val credentialIdBytes = Base64.decode(
                credentialId.urlSafeToStandard(),
                Base64.NO_WRAP
            )
            val assertionBytes = Base64.decode(
                signature.urlSafeToStandard(),
                Base64.NO_WRAP
            )
            val userIdBytes = if (!userHandle.isNullOrBlank()) {
                Base64.decode(userHandle.urlSafeToStandard(), Base64.NO_WRAP)
            } else {
                null
            }

            // Update sign count in local storage
            val credIdBase64 = Base64.encodeToString(credentialIdBytes, Base64.NO_WRAP)
            val existingRecord = credentialManager.get(credIdBase64)
            if (existingRecord != null) {
                credentialManager.updateSignCount(
                    credIdBase64,
                    existingRecord.signCount + 1
                )
            }

            PMSSLogger.i(TAG, "FIDO authentication successful")

            AuthResult.Success(
                credentialId = credentialIdBytes,
                assertion = assertionBytes,
                userId = userIdBytes,
                signCount = (existingRecord?.signCount ?: 0L) + 1
            )
        } catch (e: GetCredentialCancellationException) {
            PMSSLogger.d(TAG, "FIDO authentication cancelled by user")
            AuthResult.Failure(
                reason = FailureReason.USER_CANCELLED,
                message = "Authentication cancelled by user",
                cause = e
            )
        } catch (e: GetCredentialException) {
            PMSSLogger.e(TAG, "FIDO authentication failed", e)
            val reason = mapGetExceptionToReason(e)
            AuthResult.Failure(
                reason = reason,
                message = "Authentication failed: ${e.message}",
                cause = e
            )
        } catch (e: Exception) {
            PMSSLogger.e(TAG, "Unexpected error during FIDO authentication", e)
            AuthResult.Failure(
                reason = FailureReason.INTERNAL_ERROR,
                message = "Unexpected error: ${e.message}",
                cause = e
            )
        }
    }

    /**
     * Builds the JSON request for FIDO2 credential creation (registration).
     *
     * Constructs a PublicKeyCredentialCreationOptions JSON object
     * compliant with the WebAuthn specification.
     *
     * @param userId The user handle.
     * @param challenge The registration challenge.
     * @param displayName Display name for the credential.
     * @return JSON string for [CreatePublicKeyCredentialRequest].
     */
    internal fun buildRegistrationRequestJson(
        userId: String,
        challenge: ByteArray,
        displayName: String
    ): String {
        val challengeB64 = Base64.encodeToString(challenge, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val userIdB64 = Base64.encodeToString(
            userId.toByteArray(Charsets.UTF_8),
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
        )

        val json = JSONObject().apply {
            put("challenge", challengeB64)

            put("rp", JSONObject().apply {
                put("id", config.fidoRpId)
                put("name", config.fidoRpName)
            })

            put("user", JSONObject().apply {
                put("id", userIdB64)
                put("name", userId)
                put("displayName", displayName)
            })

            put("pubKeyCredParams", JSONArray().apply {
                // ES256 preferred
                put(JSONObject().apply {
                    put("type", "public-key")
                    put("alg", COSE_ALG_ES256)
                })
                // RS256 fallback
                put(JSONObject().apply {
                    put("type", "public-key")
                    put("alg", COSE_ALG_RS256)
                })
            })

            put("timeout", REGISTRATION_TIMEOUT_MS)

            put("authenticatorSelection", JSONObject().apply {
                put("authenticatorAttachment",
                    if (config.preferPlatformAuthenticator) "platform" else "cross-platform"
                )
                put("residentKey", "preferred")
                put("requireResidentKey", false)
                put("userVerification",
                    if (config.requireUserVerification) "required" else "preferred"
                )
            })

            put("attestation", "direct")
        }

        return json.toString()
    }

    /**
     * Builds the JSON request for FIDO2 assertion (authentication).
     *
     * Constructs a PublicKeyCredentialRequestOptions JSON object
     * compliant with the WebAuthn specification.
     *
     * @param challenge The authentication challenge.
     * @param uvRequired Whether user verification is required.
     * @param allowedCredentials Optional list of allowed credential IDs.
     * @return JSON string for [GetPublicKeyCredentialOption].
     */
    internal fun buildAuthenticationRequestJson(
        challenge: ByteArray,
        uvRequired: Boolean,
        allowedCredentials: List<ByteArray>
    ): String {
        val challengeB64 = Base64.encodeToString(challenge, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

        val json = JSONObject().apply {
            put("challenge", challengeB64)
            put("rpId", config.fidoRpId)
            put("timeout", AUTHENTICATION_TIMEOUT_MS)
            put("userVerification", if (uvRequired) "required" else "preferred")

            if (allowedCredentials.isNotEmpty()) {
                put("allowCredentials", JSONArray().apply {
                    for (credId in allowedCredentials) {
                        put(JSONObject().apply {
                            put("type", "public-key")
                            put("id", Base64.encodeToString(
                                credId,
                                Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
                            ))
                            put("transports", JSONArray().apply {
                                put("internal")
                                put("hybrid")
                                put("usb")
                                put("ble")
                                put("nfc")
                            })
                        })
                    }
                })
            }
        }

        return json.toString()
    }

    /**
     * Gets or creates the Android Credential Manager instance.
     */
    private fun getOrCreateCredentialManager(activity: Activity): AndroidxCredentialManager {
        return androidCredentialManager ?: AndroidxCredentialManager.create(activity).also {
            androidCredentialManager = it
        }
    }

    /**
     * Generates a cryptographically secure random challenge.
     */
    private fun generateChallenge(): ByteArray {
        val challenge = ByteArray(CHALLENGE_LENGTH)
        java.security.SecureRandom().nextBytes(challenge)
        return challenge
    }

    /**
     * Converts URL-safe Base64 to standard Base64.
     */
    private fun String.urlSafeToStandard(): String {
        return replace('-', '+').replace('_', '/')
    }

    /**
     * Maps a [CreateCredentialException] to an [EnrollFailureReason].
     */
    private fun mapCreateExceptionToReason(e: CreateCredentialException): EnrollFailureReason {
        return when (e) {
            is CreateCredentialCancellationException -> EnrollFailureReason.USER_CANCELLED
            else -> when {
                e.message?.contains("user verification", ignoreCase = true) == true ->
                    EnrollFailureReason.USER_VERIFICATION_FAILED
                e.message?.contains("not supported", ignoreCase = true) == true ->
                    EnrollFailureReason.AUTHENTICATOR_UNAVAILABLE
                else -> EnrollFailureReason.INTERNAL_ERROR
            }
        }
    }

    /**
     * Maps a [GetCredentialException] to a [FailureReason].
     */
    private fun mapGetExceptionToReason(e: GetCredentialException): FailureReason {
        return when (e) {
            is GetCredentialCancellationException -> FailureReason.USER_CANCELLED
            else -> when {
                e.message?.contains("no credentials", ignoreCase = true) == true ->
                    FailureReason.CREDENTIAL_NOT_FOUND
                e.message?.contains("user verification", ignoreCase = true) == true ->
                    FailureReason.USER_VERIFICATION_FAILED
                e.message?.contains("not supported", ignoreCase = true) == true ->
                    FailureReason.AUTHENTICATOR_UNAVAILABLE
                else -> FailureReason.INTERNAL_ERROR
            }
        }
    }

    /**
     * Generates an ISO-8601 UTC timestamp string.
     */
    private fun generateIsoTimestamp(): String {
        val sdf = SimpleDateFormat(ISO_8601_FORMAT, Locale.US)
        sdf.timeZone = TimeZone.getTimeZone("UTC")
        return sdf.format(Date())
    }

    companion object {
        private const val TAG = "FidoAuthenticator"

        /** COSE algorithm identifier for ES256. */
        private const val COSE_ALG_ES256 = -7

        /** COSE algorithm identifier for RS256. */
        private const val COSE_ALG_RS256 = -257

        /** Registration timeout in milliseconds (2 minutes). */
        private const val REGISTRATION_TIMEOUT_MS = 120_000L

        /** Authentication timeout in milliseconds (2 minutes). */
        private const val AUTHENTICATION_TIMEOUT_MS = 120_000L

        /** Challenge length in bytes. */
        private const val CHALLENGE_LENGTH = 32

        /** ISO-8601 date format pattern with millisecond precision. */
        private const val ISO_8601_FORMAT = "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'"
    }
}
