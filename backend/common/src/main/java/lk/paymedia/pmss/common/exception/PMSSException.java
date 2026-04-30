package lk.paymedia.pmss.common.exception;

/**
 * Base exception class for all PMSS-specific exceptions.
 * All custom exceptions in the PMSS system should extend this class.
 */
public class PMSSException extends RuntimeException {

    private final String errorCode;

    public PMSSException(String message) {
        super(message);
        this.errorCode = "PMSS_GENERIC_ERROR";
    }

    public PMSSException(String message, Throwable cause) {
        super(message, cause);
        this.errorCode = "PMSS_GENERIC_ERROR";
    }

    public PMSSException(String errorCode, String message) {
        super(message);
        this.errorCode = errorCode;
    }

    public PMSSException(String errorCode, String message, Throwable cause) {
        super(message, cause);
        this.errorCode = errorCode;
    }

    public String getErrorCode() {
        return errorCode;
    }
}
