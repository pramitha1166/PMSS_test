package lk.paymedia.pmss.common.exception;

/**
 * Exception thrown when an HMAC or digital signature validation fails.
 */
public class InvalidSignatureException extends PMSSException {

    private static final String ERROR_CODE = "PMSS_INVALID_SIGNATURE";

    public InvalidSignatureException(String message) {
        super(ERROR_CODE, message);
    }

    public InvalidSignatureException(String message, Throwable cause) {
        super(ERROR_CODE, message, cause);
    }
}
