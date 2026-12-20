package dev.tsk.auth.redis.events;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.events.TskBrokerAuthEventPublisher;
import dev.tsk.auth.events.TskEventJson;
import dev.tsk.auth.events.TskEventSender;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.data.redis.core.StringRedisTemplate;

/**
 * Publishes auth events to Redis when tsk.auth.redis.events.enabled=true and a StringRedisTemplate exists:
 *   tsk.auth.redis.events.mode=stream   (default) a Redis Stream — events are kept and read by consumer groups
 *   tsk.auth.redis.events.mode=pubsub   a Pub/Sub channel — best effort, nothing is kept
 *
 * Replaces the core's no-op publisher, like the Kafka module does. Register your own {@code tskAuthRedisEventSender}
 * or AuthEventPublisher bean to replace either part.
 */
// Before the core (it registers a no-op AuthEventPublisher when none exists yet); after Spring Boot's Redis
// configuration (Boot 3 and Boot 4 names), which provides the StringRedisTemplate.
@AutoConfiguration(beforeName = "dev.tsk.auth.autoconfigure.AuthAutoConfiguration", afterName = {
        "org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration",
        "org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration"})
@ConditionalOnClass(StringRedisTemplate.class)
@ConditionalOnProperty(prefix = "tsk.auth.redis.events", name = "enabled", havingValue = "true")
public class RedisEventsAutoConfiguration {

    static final String STREAM = "stream";
    static final String PUBSUB = "pubsub";

    @Value("${tsk.auth.redis.events.mode:stream}")
    private String mode;

    @Value("${tsk.auth.redis.events.key:tsk:auth:events}")
    private String key;

    @Value("${tsk.auth.redis.events.max-length:100000}")
    private long maxLength;

    @Value("${spring.application.name:tsk-auth}")
    private String appName;

    @Bean
    @ConditionalOnBean(StringRedisTemplate.class)
    @ConditionalOnMissingBean(name = "tskAuthRedisEventSender")
    public TskEventSender tskAuthRedisEventSender(StringRedisTemplate redis) {
        return switch (modeOf(mode)) {
            case PUBSUB -> new TskRedisPubSubEventSender(redis, key);
            default     -> new TskRedisStreamEventSender(redis, key, maxLength);
        };
    }

    @Bean
    @ConditionalOnBean(name = "tskAuthRedisEventSender")
    @ConditionalOnMissingBean(AuthEventPublisher.class)
    public AuthEventPublisher redisAuthEventPublisher(TskEventSender tskAuthRedisEventSender,
                                                      ObjectProvider<ObjectMapper> objectMapper) {
        return new TskBrokerAuthEventPublisher(tskAuthRedisEventSender,
                TskEventJson.forEvents(objectMapper.getIfAvailable(ObjectMapper::new)), "tsk-auth:" + appName);
    }

    /** The configured mode, checked so a typo fails at startup instead of silently picking one. */
    static String modeOf(String mode) {
        String value = mode == null ? STREAM : mode.trim().toLowerCase(java.util.Locale.ROOT);
        if (!STREAM.equals(value) && !PUBSUB.equals(value)) {
            throw new IllegalStateException("tsk.auth.redis.events.mode must be 'stream' or 'pubsub', not '" + mode + "'");
        }
        return value;
    }
}
