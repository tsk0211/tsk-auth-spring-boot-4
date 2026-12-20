package dev.tsk.auth.cache;

import dev.tsk.email.outbox.EmailOutboxStore;
import dev.tsk.email.outbox.testing.EmailOutboxStoreContract;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.util.Set;

/**
 * The outbox contract on a real Redis. With {@code TSK_TEST_REDIS_HOST} set (CI) Redis must be reachable; without it
 * the test uses localhost:6379 when something answers there and is skipped otherwise.
 */
class RedisEmailOutboxStoreTest extends EmailOutboxStoreContract {

    private static LettuceConnectionFactory factory;
    private static StringRedisTemplate redis;

    @BeforeAll
    static void connect() {
        String host = System.getenv("TSK_TEST_REDIS_HOST");
        boolean required = host != null && !host.isBlank();
        factory = new LettuceConnectionFactory(new RedisStandaloneConfiguration(required ? host : "localhost", 6379));
        factory.afterPropertiesSet();
        try {
            factory.getConnection().ping();
        } catch (RuntimeException e) {
            factory.destroy();
            if (required) throw new IllegalStateException("TSK_TEST_REDIS_HOST is set but Redis at " + host + ":6379 is unreachable", e);
            Assumptions.abort("no Redis on localhost:6379");
        }
        redis = new StringRedisTemplate(factory);
    }

    @AfterAll
    static void disconnect() {
        if (factory != null) factory.destroy();
    }

    @Override
    protected EmailOutboxStore newStore() {
        Set<String> keys = redis.keys(RedisEmailOutboxStore.PREFIX + "*");
        if (keys != null && !keys.isEmpty()) redis.delete(keys);
        return new RedisEmailOutboxStore(redis);
    }
}
