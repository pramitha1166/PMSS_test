package lk.paymedia.pmss.common.exception;

/**
 * Exception thrown when a security event fails validation checks.
 */
public class EventValidationException extends PMSSException {

    private static final String ERROR_CODE = "PMSS_EVENT_VALIDATION_FAILED";

    public EventValidationException(String message) {
        super(ERROR_CODE, message);
    }

    public EventValidationException(String message, Throwable cause) {
        super(ERROR_CODE, message, cause);
    }
}
