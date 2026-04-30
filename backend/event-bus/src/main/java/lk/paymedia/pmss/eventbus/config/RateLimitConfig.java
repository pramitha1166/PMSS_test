package lk.paymedia.pmss.eventbus.config;

import com.google.common.cache.CacheBuilder;
import com.google.common.cache.CacheLoader;
import com.google.common.cache.LoadingCache;
import com.google.common.util.concurrent.RateLimiter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;

import java.util.concurrent.TimeUnit;

/**
 * Rate limiting configuration using Guava RateLimiter.
 * Enforces a maximum number of events per minute per appId.
 */
@Configuration
public class RateLimitConfig {

    private final int eventsPerMinute;

    /**
     * Cache of rate limiters keyed by appId.
     * Rate limiters are evicted after 10 minutes of inactivity.
     */
    private final LoadingCache<String, RateLimiter> rateLimiters;

    public RateLimitConfig(
            @Value("${pmss.event-bus.rate-limit.events-per-minute:1000}") int eventsPerMinute
    ) {
        this.eventsPerMinute = eventsPerMinute;

        this.rateLimiters = CacheBuilder.newBuilder()
                .expireAfterAccess(10, TimeUnit.MINUTES)
                .maximumSize(10000)
                .build(new CacheLoader<>() {
                    @Override
                    public RateLimiter load(String appId) {
                        // Convert events/minute to events/second for Guava
                        double permitsPerSecond = eventsPerMinute / 60.0;
                        return RateLimiter.create(permitsPerSecond);
                    }
                });
    }

    /**
     * Attempts to acquire a permit for the given appId.
     * Non-blocking: returns immediately with the result.
     *
     * @param appId the application identifier
     * @return true if the request is within rate limits, false otherwise
     */
    public boolean tryAcquire(String appId) {
        RateLimiter limiter = rateLimiters.getUnchecked(appId);
        return limiter.tryAcquire();
    }

    /**
     * Returns the configured rate limit in events per minute.
     */
    public int getEventsPerMinute() {
        return eventsPerMinute;
    }
}
