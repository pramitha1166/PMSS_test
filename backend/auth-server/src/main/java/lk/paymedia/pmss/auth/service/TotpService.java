package lk.paymedia.pmss.auth.service;

import com.eatthepath.otp.HmacOneTimePasswordGenerator;
import com.eatthepath.otp.TimeBasedOneTimePasswordGenerator;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.WriterException;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import lk.paymedia.pmss.auth.dto.TotpEnrollResponse;
import lk.paymedia.pmss.auth.model.TotpCredentialEntity;
import lk.paymedia.pmss.auth.repository.TotpCredentialRepository;
import lk.paymedia.pmss.common.exception.PMSSException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

/**
 * Service implementing TOTP and HOTP generation and verification.
 * Uses the java-otp library for OTP computations and ZXing for QR code generation.
 */
@Service
public class TotpService {

    private static final Logger log = LoggerFactory.getLogger(TotpService.class);

    private static final String HMAC_ALGORITHM = "HmacSHA1";

    private final TotpCredentialRepository credentialRepository;
    private final SecureRandom secureRandom;

    @Value("${pmss.auth.totp.issuer:PayMedia PMSS}")
    private String issuer;

    @Value("${pmss.auth.totp.digits:6}")
    private int digits;

    @Value("${pmss.auth.totp.period-seconds:30}")
    private int periodSeconds;

    @Value("${pmss.auth.totp.algorithm:SHA1}")
    private String algorithm;

    @Value("${pmss.auth.totp.secret-length-bytes:20}")
    private int secretLengthBytes;

    @Value("${pmss.auth.totp.tolerance-steps:1}")
    private int toleranceSteps;

    public TotpService(TotpCredentialRepository credentialRepository) {
        this.credentialRepository = credentialRepository;
        this.secureRandom = new SecureRandom();
    }

    /**
     * Enrolls a user for TOTP authentication by generating a shared secret,
     * building a provisioning URI, and rendering a QR code.
     *
     * @param userId    the user identifier
     * @param appId     the application identifier
     * @param userEmail the user's email for the provisioning URI label
     * @return enrollment response with secret, URI, and QR code image
     */
    @Transactional
    public TotpEnrollResponse enroll(String userId, String appId, String userEmail) {
        log.debug("Enrolling TOTP for user: {}", userId);

        // Check if already enrolled
        credentialRepository.findByUserIdAndAppId(userId, appId).ifPresent(existing -> {
            if (existing.isEnabled()) {
                throw new PMSSException("TOTP_ALREADY_ENROLLED",
                        "User already has an active TOTP enrollment for this application");
            }
            // Disable the old credential before re-enrolling
            existing.setEnabled(false);
            credentialRepository.save(existing);
        });

        // Generate the secret
        byte[] secretBytes = generateSecret();
        String secretBase32 = base32Encode(secretBytes);

        // Build provisioning URI
        String provisioningUri = generateProvisioningUri(secretBase32, userEmail, issuer);

        // Generate QR code
        String qrCodeBase64 = generateQrCodeBase64(provisioningUri);

        // Persist the credential
        TotpCredentialEntity entity = TotpCredentialEntity.builder()
                .userId(userId)
                .appId(appId)
                .secretKey(secretBase32)
                .algorithm(algorithm)
                .digits(digits)
                .period(periodSeconds)
                .enabled(true)
                .build();
        credentialRepository.save(entity);

        log.info("TOTP enrolled for user: {}", userId);

        return new TotpEnrollResponse(
                secretBase32,
                provisioningUri,
                algorithm,
                digits,
                periodSeconds,
                qrCodeBase64
        );
    }

    /**
     * Verifies a TOTP code against the stored secret for a user.
     * Allows a configurable window of tolerance (default: +/-1 time step).
     *
     * @param userId the user identifier
     * @param appId  the application identifier
     * @param code   the TOTP code to verify
     * @return true if the code is valid within the tolerance window
     */
    @Transactional(readOnly = true)
    public boolean verifyTotp(String userId, String appId, String code) {
        log.debug("Verifying TOTP for user: {}", userId);

        TotpCredentialEntity credential = credentialRepository
                .findByUserIdAndAppIdAndEnabledTrue(userId, appId)
                .orElseThrow(() -> new PMSSException("TOTP_NOT_ENROLLED",
                        "No active TOTP enrollment found for user: " + userId));

        byte[] secretBytes = base32Decode(credential.getSecretKey());
        SecretKeySpec keySpec = new SecretKeySpec(secretBytes, HMAC_ALGORITHM);

        try {
            TimeBasedOneTimePasswordGenerator totp = new TimeBasedOneTimePasswordGenerator(
                    Duration.ofSeconds(credential.getPeriod()),
                    credential.getDigits(),
                    TimeBasedOneTimePasswordGenerator.TOTP_ALGORITHM_HMAC_SHA1
            );

            Instant now = Instant.now();
            Duration period = Duration.ofSeconds(credential.getPeriod());

            // Check the current step and tolerance window
            for (int i = -toleranceSteps; i <= toleranceSteps; i++) {
                Instant checkTime = now.plus(period.multipliedBy(i));
                String expectedCode = String.format("%0" + credential.getDigits() + "d",
                        totp.generateOneTimePassword(keySpec, checkTime));
                if (expectedCode.equals(code)) {
                    log.debug("TOTP verified for user: {} (step offset: {})", userId, i);
                    return true;
                }
            }

            log.debug("TOTP verification failed for user: {}", userId);
            return false;

        } catch (InvalidKeyException e) {
            throw new PMSSException("TOTP_VERIFICATION_ERROR",
                    "Failed to verify TOTP: " + e.getMessage(), e);
        }
    }

    /**
     * Verifies an HOTP code against the stored secret for a user.
     *
     * @param userId  the user identifier
     * @param appId   the application identifier
     * @param code    the HOTP code to verify
     * @param counter the counter value to use for verification
     * @return true if the code is valid
     */
    @Transactional(readOnly = true)
    public boolean verifyHotp(String userId, String appId, String code, long counter) {
        log.debug("Verifying HOTP for user: {} with counter: {}", userId, counter);

        TotpCredentialEntity credential = credentialRepository
                .findByUserIdAndAppIdAndEnabledTrue(userId, appId)
                .orElseThrow(() -> new PMSSException("TOTP_NOT_ENROLLED",
                        "No active TOTP enrollment found for user: " + userId));

        byte[] secretBytes = base32Decode(credential.getSecretKey());
        SecretKeySpec keySpec = new SecretKeySpec(secretBytes, HMAC_ALGORITHM);

        try {
            HmacOneTimePasswordGenerator hotp = new HmacOneTimePasswordGenerator(credential.getDigits());

            // Check the provided counter and a small look-ahead window
            for (long c = counter; c <= counter + toleranceSteps; c++) {
                String expectedCode = String.format("%0" + credential.getDigits() + "d",
                        hotp.generateOneTimePassword(keySpec, c));
                if (expectedCode.equals(code)) {
                    log.debug("HOTP verified for user: {} (counter: {})", userId, c);
                    return true;
                }
            }

            log.debug("HOTP verification failed for user: {}", userId);
            return false;

        } catch (InvalidKeyException e) {
            throw new PMSSException("HOTP_VERIFICATION_ERROR",
                    "Failed to verify HOTP: " + e.getMessage(), e);
        }
    }

    /**
     * Generates a cryptographically random secret of the configured length.
     *
     * @return random secret bytes
     */
    byte[] generateSecret() {
        byte[] secret = new byte[secretLengthBytes];
        secureRandom.nextBytes(secret);
        return secret;
    }

    /**
     * Builds an otpauth:// provisioning URI for import into authenticator apps.
     *
     * @param secretBase32 Base32-encoded secret
     * @param userEmail    user email for the label
     * @param issuer       issuer name
     * @return the provisioning URI
     */
    String generateProvisioningUri(String secretBase32, String userEmail, String issuer) {
        String encodedIssuer = URLEncoder.encode(issuer, StandardCharsets.UTF_8);
        String encodedEmail = URLEncoder.encode(userEmail, StandardCharsets.UTF_8);
        return String.format("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=%s&digits=%d&period=%d",
                encodedIssuer, encodedEmail, secretBase32, encodedIssuer, algorithm, digits, periodSeconds);
    }

    private String generateQrCodeBase64(String content) {
        try {
            QRCodeWriter qrWriter = new QRCodeWriter();
            BitMatrix bitMatrix = qrWriter.encode(content, BarcodeFormat.QR_CODE, 300, 300);

            ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
            MatrixToImageWriter.writeToStream(bitMatrix, "PNG", outputStream);
            return Base64.getEncoder().encodeToString(outputStream.toByteArray());
        } catch (WriterException | IOException e) {
            throw new PMSSException("QR_GENERATION_ERROR",
                    "Failed to generate QR code: " + e.getMessage(), e);
        }
    }

    // RFC 4648 Base32 encoding (without padding)
    private static final String BASE32_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    static String base32Encode(byte[] data) {
        StringBuilder result = new StringBuilder();
        int buffer = 0;
        int bitsLeft = 0;

        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                bitsLeft -= 5;
                result.append(BASE32_CHARS.charAt((buffer >> bitsLeft) & 0x1F));
            }
        }
        if (bitsLeft > 0) {
            result.append(BASE32_CHARS.charAt((buffer << (5 - bitsLeft)) & 0x1F));
        }
        return result.toString();
    }

    static byte[] base32Decode(String encoded) {
        String upper = encoded.toUpperCase().replaceAll("[^A-Z2-7]", "");
        int buffer = 0;
        int bitsLeft = 0;
        ByteArrayOutputStream output = new ByteArrayOutputStream();

        for (char c : upper.toCharArray()) {
            int val = BASE32_CHARS.indexOf(c);
            if (val < 0) {
                throw new PMSSException("BASE32_DECODE_ERROR", "Invalid Base32 character: " + c);
            }
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                bitsLeft -= 8;
                output.write((buffer >> bitsLeft) & 0xFF);
            }
        }
        return output.toByteArray();
    }
}
