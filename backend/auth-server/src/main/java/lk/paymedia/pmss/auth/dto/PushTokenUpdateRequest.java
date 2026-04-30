package lk.paymedia.pmss.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

/**
 * Request to register or update a device push notification token.
 *
 * @param userId   the user identifier
 * @param deviceId the unique device identifier
 * @param token    the FCM or APNs push token
 * @param platform the push notification platform ("FCM" or "APNS")
 */
public record PushTokenUpdateRequest(
        @NotBlank(message = "userId is required")
        String userId,

        @NotBlank(message = "deviceId is required")
        String deviceId,

        @NotBlank(message = "token is required")
        String token,

        @NotBlank(message = "platform is required")
        @Pattern(regexp = "FCM|APNS", message = "platform must be FCM or APNS")
        String platform
) {
}
