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
 * Configuration for Google Play Integrity API credentials and HTTP client.
 * Binds properties from {@code pmss.attestation.google.*} in application.yml.
 */
@Configuration
@EnableConfigurationProperties(GoogleApiConfig.GoogleProperties.class)
public class GoogleApiConfig {

    /**
     * Configuration properties for Google Play Integrity API.
     *
     * @param projectNumber            Google Cloud project number
     * @param applicationCredentialsPath path to Google service account credentials JSON
     * @param decryptionKey            base64-encoded AES key for token decryption (classic mode)
     * @param verificationKey          base64-encoded EC public key for signature verification (classic mode)
     * @param apiUrl                   base URL for the Play Integrity API
     * @param verdictTtlMinutes        TTL in minutes for cached verdicts
     * @param connectTimeoutMs         HTTP connect timeout in milliseconds
     * @param readTimeoutMs            HTTP read timeout in milliseconds
     */
    @ConfigurationProperties(prefix = "pmss.attestation.google")
    public record GoogleProperties(
            String projectNumber,
            String applicationCredentialsPath,
            String decryptionKey,
            String verificationKey,
            String apiUrl,
            int verdictTtlMinutes,
            int connectTimeoutMs,
            int readTimeoutMs
    ) {
    }

    /**
     * WebClient configured for Google Play Integrity API calls.
     */
    @Bean("googleWebClient")
    public WebClient googleWebClient(GoogleProperties props) {
        HttpClient httpClient = HttpClient.create()
                .responseTimeout(Duration.ofMillis(props.readTimeoutMs() > 0
                        ? props.readTimeoutMs() : 10000));

        return WebClient.builder()
                .baseUrl(props.apiUrl() != null && !props.apiUrl().isBlank()
                        ? props.apiUrl() : "https://playintegrity.googleapis.com/v1")
                .clientConnector(new ReactorClientHttpConnector(httpClient))
                .defaultHeader("Content-Type", "application/json")
                .build();
    }
}
