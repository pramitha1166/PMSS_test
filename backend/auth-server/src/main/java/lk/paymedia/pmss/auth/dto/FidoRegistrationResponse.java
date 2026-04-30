package lk.paymedia.pmss.auth.dto;

import java.util.List;

/**
 * Response containing FIDO2 registration options (PublicKeyCredentialCreationOptions)
 * sent to the client to initiate a WebAuthn registration ceremony.
 *
 * @param challengeId              server-side challenge identifier for correlation
 * @param challengeBase64          Base64URL-encoded challenge bytes
 * @param rpId                     relying party identifier (domain)
 * @param rpName                   relying party display name
 * @param userId                   user handle (Base64URL-encoded)
 * @param userName                 user name for display
 * @param userDisplayName          human-friendly display name
 * @param pubKeyCredParams         list of supported algorithm identifiers (e.g. ES256, RS256)
 * @param timeoutMs                timeout in milliseconds for the ceremony
 * @param attestation              attestation conveyance preference
 * @param authenticatorAttachment  preferred authenticator attachment modality
 * @param userVerification         user verification requirement
 * @param excludeCredentials       credential IDs to exclude (already registered)
 */
public record FidoRegistrationResponse(
        String challengeId,
        String challengeBase64,
        String rpId,
        String rpName,
        String userId,
        String userName,
        String userDisplayName,
        List<PubKeyCredParam> pubKeyCredParams,
        long timeoutMs,
        String attestation,
        String authenticatorAttachment,
        String userVerification,
        List<String> excludeCredentials
) {

    /**
     * Represents a supported public key credential algorithm.
     *
     * @param type the credential type (always "public-key")
     * @param alg  the COSE algorithm identifier (e.g. -7 for ES256, -257 for RS256)
     */
    public record PubKeyCredParam(String type, long alg) {
    }
}
