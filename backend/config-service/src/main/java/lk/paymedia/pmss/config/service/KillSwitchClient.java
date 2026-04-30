package lk.paymedia.pmss.config.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * HTTP client that checks the Console API for active kill switch payloads.
 *
 * Results are cached for 60 seconds to avoid hitting console-api on every
 * SDK config poll. Cache entries are per-appId.
 */
@Component
public class KillSwitchClient {

    private static final Logger log = LoggerFactory.getLogger(KillSwitchClient.class);
    private static final long CACHE_TTL_MS = 60_000; // 60 seconds

    @Value("${pmss.console-api.url:http://console-api:8086}")
    private String consoleApiUrl;

    private final HttpClient httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    private final ObjectMapper objectMapper = new ObjectMapper();

    /** Cache: appId -> (signedPayload JSON, timestamp) */
    private final ConcurrentHashMap<String, CacheEntry> cache = new ConcurrentHashMap<>();

    /**
     * Returns the signed kill switch payload for an app, or empty if none active.
     *
     * @param appId The application ID.
     * @return The signed payload JSON (containing "payload" and "signature" fields),
     *         or empty if no active kill switch.
     */
    public Optional<Map<String, String>> getActiveKillSwitch(String appId) {
        // Check cache first
        CacheEntry cached = cache.get(appId);
        if (cached != null && !cached.isExpired()) {
            return cached.value;
        }

        try {
            String url = consoleApiUrl + "/api/v1/admin/kill-switch/" + appId;
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofSeconds(3))
                    .GET()
                    .build();

            HttpResponse<String> response = httpClient.send(request,
                    HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() == 204) {
                // No active kill switch
                cache.put(appId, new CacheEntry(Optional.empty()));
                return Optional.empty();
            }

            if (response.statusCode() == 200) {
                JsonNode json = objectMapper.readTree(response.body());
                String signedPayload = json.get("signed_payload").asText();

                // Parse the signed payload to extract payload and signature
                JsonNode signed = objectMapper.readTree(signedPayload);
                Map<String, String> result = Map.of(
                        "payload", signed.get("payload").asText(),
                        "signature", signed.get("signature").asText()
                );

                cache.put(appId, new CacheEntry(Optional.of(result)));
                return Optional.of(result);
            }

            log.warn("Kill switch check returned HTTP {}", response.statusCode());
            cache.put(appId, new CacheEntry(Optional.empty()));
            return Optional.empty();

        } catch (Exception e) {
            log.debug("Kill switch check failed for {}: {}", appId, e.getMessage());
            // On error, return empty (fail-open for config delivery, fail-closed for enforcement)
            return Optional.empty();
        }
    }

    private static class CacheEntry {
        final Optional<Map<String, String>> value;
        final long timestamp;

        CacheEntry(Optional<Map<String, String>> value) {
            this.value = value;
            this.timestamp = System.currentTimeMillis();
        }

        boolean isExpired() {
            return System.currentTimeMillis() - timestamp > CACHE_TTL_MS;
        }
    }
}
