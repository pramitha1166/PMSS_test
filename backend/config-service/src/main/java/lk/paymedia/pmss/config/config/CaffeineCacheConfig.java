package lk.paymedia.pmss.config.config;

import com.github.benmanes.caffeine.cache.Caffeine;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.cache.CacheManager;
import org.springframework.cache.annotation.EnableCaching;
import org.springframework.cache.caffeine.CaffeineCacheManager;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Duration;

/**
 * Default (Caffeine) cache configuration for the Config Service.
 *
 * <p>Activated by default. Set {@code pmss.cache.provider=redis} to
 * delegate caching to Redis via {@link RedisConfig} instead. Caffeine
 * keeps caches pod-local, which is acceptable for policy and cert-pin
 * lookups with short TTLs; multi-pod invalidation is handled by TTL
 * expiry rather than cross-pod coordination.
 */
@Configuration
@EnableCaching
@ConditionalOnProperty(name = "pmss.cache.provider", havingValue = "caffeine", matchIfMissing = true)
public class CaffeineCacheConfig {

    @Value("${pmss.config.policy-cache-ttl-minutes:5}")
    private long policyCacheTtlMinutes;

    @Value("${pmss.config.cert-pin-cache-ttl-minutes:30}")
    private long certPinCacheTtlMinutes;

    @Bean
    public CacheManager cacheManager() {
        CaffeineCacheManager manager = new CaffeineCacheManager();
        // Default spec for any unregistered cache name.
        manager.setCaffeine(Caffeine.newBuilder()
                .maximumSize(10_000)
                .expireAfterWrite(Duration.ofMinutes(5))
                .recordStats());

        // Per-cache tuning.
        manager.registerCustomCache("policies",
                Caffeine.newBuilder()
                        .maximumSize(10_000)
                        .expireAfterWrite(Duration.ofMinutes(policyCacheTtlMinutes))
                        .recordStats()
                        .build());

        manager.registerCustomCache("cert-pins",
                Caffeine.newBuilder()
                        .maximumSize(10_000)
                        .expireAfterWrite(Duration.ofMinutes(certPinCacheTtlMinutes))
                        .recordStats()
                        .build());

        return manager;
    }
}
