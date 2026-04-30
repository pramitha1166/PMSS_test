package lk.paymedia.pmss.common.exception;

/**
 * Exception thrown when a policy configuration cannot be found for a given app ID.
 */
public class PolicyNotFoundException extends PMSSException {

    private static final String ERROR_CODE = "PMSS_POLICY_NOT_FOUND";

    public PolicyNotFoundException(String appId) {
        super(ERROR_CODE, "Policy not found for app ID: " + appId);
    }

    public PolicyNotFoundException(String appId, Throwable cause) {
        super(ERROR_CODE, "Policy not found for app ID: " + appId, cause);
    }
}
