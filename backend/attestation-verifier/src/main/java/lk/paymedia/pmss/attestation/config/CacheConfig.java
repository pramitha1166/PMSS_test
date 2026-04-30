package lk.paymedia.pmss.attestation.config;

import com.github.benmanes.caffeine.cache.Caffeine;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cache.CacheManager;
import org.springframework.cache.caffeine.CaffeineCacheManager;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.concurrent.TimeUnit;

/**
 * Caffeine cache configuration for verdict and credential caching.
 * Provides named caches with configurable TTL and maximum size.
 */
@Configuration
public class CacheConfig {

    public static final String PLAY_INTEGRITY_VERDICTS_CACHE = "playIntegrityVerdicts";
    public static final String APP_ATTEST_CREDENTIALS_CACHE = "appAttestCredentials";
    public static final String DEVICE_CHECK_STATE_CACHE = "deviceCheckState";

    @Value("${pmss.attestation.cache.verdict-max-size:10000}")
    private long verdictMaxSize;

    @Value("${pmss.attestation.cache.verdict-ttl-minutes:60}")
    private long verdictTtlMinutes;

    @Value("${pmss.attestation.cache.credential-max-size:50000}")
    private long credentialMaxSize;

    @Value("${pmss.attestation.cache.credential-ttl-minutes:1440}")
    private long credentialTtlMinutes;

    /**
     * Primary cache manager using Caffeine with time-based expiration.
     */
    @Bean
    public CacheManager cacheManager() {
        CaffeineCacheManager cacheManager = new CaffeineCacheManager();
        cacheManager.setCacheNames(java.util.List.of(
                PLAY_INTEGRITY_VERDICTS_CACHE,
                APP_ATTEST_CREDENTIALS_CACHE,
                DEVICE_CHECK_STATE_CACHE
        ));
        cacheManager.setCaffeine(defaultCaffeine());
        return cacheManager;
    }

    /**
     * Default Caffeine configuration with verdict cache settings.
     */
    private Caffeine<Object, Object> defaultCaffeine() {
        return Caffeine.newBuilder()
                .maximumSize(verdictMaxSize)
                .expireAfterWrite(verdictTtlMinutes, TimeUnit.MINUTES)
                .recordStats();
    }
}
