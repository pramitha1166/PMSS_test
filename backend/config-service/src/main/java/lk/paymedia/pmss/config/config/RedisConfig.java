package lk.paymedia.pmss.config.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.cache.CacheManager;
import org.springframework.cache.annotation.EnableCaching;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.cache.RedisCacheConfiguration;
import org.springframework.data.redis.cache.RedisCacheManager;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.GenericJackson2JsonRedisSerializer;
import org.springframework.data.redis.serializer.RedisSerializationContext;
import org.springframework.data.redis.serializer.StringRedisSerializer;

import java.time.Duration;

/**
 * Redis cache configuration for the Config Service.
 * Configures cache TTLs, serialization, and cache regions.
 *
 * <p>Opt-in: activated only when {@code pmss.cache.provider=redis}. The
 * default provider is Caffeine (see {@link CaffeineCacheConfig}).
 */
@Configuration
@EnableCaching
@ConditionalOnProperty(name = "pmss.cache.provider", havingValue = "redis")
public class RedisConfig {

    @Value("${pmss.config.policy-cache-ttl-minutes:15}")
    private long policyCacheTtlMinutes;

    @Bean
    public RedisTemplate<String, Object> redisTemplate(RedisConnectionFactory connectionFactory) {
        RedisTemplate<String, Object> template = new RedisTemplate<>();
        template.setConnectionFactory(connectionFactory);
        template.setKeySerializer(new StringRedisSerializer());
        template.setValueSerializer(new GenericJackson2JsonRedisSerializer());
        template.setHashKeySerializer(new StringRedisSerializer());
        template.setHashValueSerializer(new GenericJackson2JsonRedisSerializer());
        template.afterPropertiesSet();
        return template;
    }

    @Bean
    public CacheManager cacheManager(RedisConnectionFactory connectionFactory) {
        RedisCacheConfiguration defaultConfig = RedisCacheConfiguration.defaultCacheConfig()
                .serializeKeysWith(RedisSerializationContext.SerializationPair
                        .fromSerializer(new StringRedisSerializer()))
                .serializeValuesWith(RedisSerializationContext.SerializationPair
                        .fromSerializer(new GenericJackson2JsonRedisSerializer()))
                .disableCachingNullValues();

        RedisCacheConfiguration policyConfig = defaultConfig
                .entryTtl(Duration.ofMinutes(policyCacheTtlMinutes))
                .prefixCacheNameWith("pmss:config:");

        RedisCacheConfiguration certPinConfig = defaultConfig
                .entryTtl(Duration.ofMinutes(30))
                .prefixCacheNameWith("pmss:pins:");

        return RedisCacheManager.builder(connectionFactory)
                .cacheDefaults(defaultConfig)
                .withCacheConfiguration("policies", policyConfig)
                .withCacheConfiguration("cert-pins", certPinConfig)
                .build();
    }
}
