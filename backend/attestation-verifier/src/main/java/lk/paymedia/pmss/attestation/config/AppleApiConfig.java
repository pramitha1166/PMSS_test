package lk.paymedia.pmss.attestation.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.netty.http.client.HttpClient;

import java.time.Duration;

/**
 * Configuration for Apple App Attest and DeviceCheck API credentials and HTTP client.
 * Binds properties from {@code pmss.attestation.apple.*} in application.yml.
 */
@Configuration
@EnableConfigurationProperties(AppleApiConfig.AppleProperties.class)
public class AppleApiConfig {

    /**
     * Configuration properties for Apple attestation APIs.
     *
     * @param appId              Apple App ID (TeamID.BundleID)
     * @param teamId             Apple Developer Team ID
     * @param keyId              Key ID for the AuthKey (.p8)
     * @param authKeyPath        filesystem path to the AuthKey .p8 file
     * @param environment        attestation environment: "production" or "development"
     * @param attestRootCaUrl    URL to Apple's App Attestation Root CA certificate
     * @param deviceCheckApiUrl  base URL for the Apple DeviceCheck API
     * @param connectTimeoutMs   HTTP connect timeout in milliseconds
     * @param readTimeoutMs      HTTP read timeout in milliseconds
     */
    @ConfigurationProperties(prefix = "pmss.attestation.apple")
    public record AppleProperties(
            String appId,
            String teamId,
            String keyId,
            String authKeyPath,
            String environment,
            String attestRootCaUrl,
            String deviceCheckApiUrl,
            int connectTimeoutMs,
            int readTimeoutMs
    ) {

        /**
         * Returns whether the attestation environment is production.
         */
        public boolean isProduction() {
            return "production".equalsIgnoreCase(environment);
        }
    }

    /**
     * WebClient configured for Apple DeviceCheck/App Attest API calls.
     */
    @Bean("appleWebClient")
    public WebClient appleWebClient(AppleProperties props) {
        HttpClient httpClient = HttpClient.create()
                .responseTimeout(Duration.ofMillis(props.readTimeoutMs() > 0
                        ? props.readTimeoutMs() : 10000));

        return WebClient.builder()
                .baseUrl(props.deviceCheckApiUrl() != null && !props.deviceCheckApiUrl().isBlank()
                        ? props.deviceCheckApiUrl() : "https://api.devicecheck.apple.com/v1")
                .clientConnector(new ReactorClientHttpConnector(httpClient))
                .defaultHeader("Content-Type", "application/json")
                .build();
    }
}
