package dev.tsk.auth.redis.events;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.events.TskAuthEventDispatcher;
import dev.tsk.auth.events.TskAuthEventMessage;
import dev.tsk.auth.events.TskBrokerAuthEventPublisher;
import dev.tsk.auth.events.TskEventJson;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.listener.ChannelTopic;
import org.springframework.data.redis.listener.RedisMessageListenerContainer;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/**
 * Both Redis modes on a real Redis: an event published through the same publisher the auto-configuration builds
 * comes back to a handler. With {@code TSK_TEST_REDIS_HOST} set (CI) Redis must be reachable; without it the test uses
 * localhost:6379 when something answers there and is skipped otherwise.
 */
class RedisEventsRoundTripTest {

    private static LettuceConnectionFactory factory;
    private static StringRedisTemplate redis;

    private final ObjectMapper mapper = TskEventJson.forEvents(new ObjectMapper());
    private final List<TskAuthEventMessage> received = new CopyOnWriteArrayList<>();
    private final TskAuthEventDispatcher dispatcher = new TskAuthEventDispatcher(List.of(received::add), mapper);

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

    private static AuthEvent login(String userId) {
        return new AuthEvent(EventType.LOGIN_SUCCESS, userId, "password", null, null, true,
                java.time.Instant.parse("2026-12-18T10:00:00Z"), Map.of());
    }

    @Test
    void aStreamEventReachesTheHandlerAndIsAcknowledged() {
        String key = "tsk:auth:test:" + UUID.randomUUID();
        TskRedisStreamEventListener listener = new TskRedisStreamEventListener(redis, dispatcher, key, "g", "c1");
        listener.start();
        try {
            new TskBrokerAuthEventPublisher(new TskRedisStreamEventSender(redis, key, 100), mapper, "tsk-auth:test")
                    .publish(login("user-42"));

            await().atMost(Duration.ofSeconds(10)).until(() -> received.size() == 1);
            assertThat(received.get(0).aggregateId()).isEqualTo("user-42");
            await().atMost(Duration.ofSeconds(5)).until(() -> redis.opsForStream().pending(key, "g").getTotalPendingMessages() == 0);
        } finally {
            listener.stop();
            redis.delete(key);
        }
    }

    @Test
    void aPendingStreamEventIsRetriedWhenTheConsumerStartsAgain() {
        String key = "tsk:auth:test:" + UUID.randomUUID();
        TskAuthEventDispatcher failing = new TskAuthEventDispatcher(List.of(e -> {
            throw new IllegalStateException("database down");
        }), mapper);
        TskRedisStreamEventListener first = new TskRedisStreamEventListener(redis, failing, key, "g", "c1");
        first.start();
        try {
            new TskBrokerAuthEventPublisher(new TskRedisStreamEventSender(redis, key, 100), mapper, "tsk-auth:test")
                    .publish(login("user-7"));
            await().atMost(Duration.ofSeconds(10))
                    .until(() -> redis.opsForStream().pending(key, "g").getTotalPendingMessages() == 1);
        } finally {
            first.stop();
        }

        TskRedisStreamEventListener restarted = new TskRedisStreamEventListener(redis, dispatcher, key, "g", "c1");
        restarted.start();
        try {
            await().atMost(Duration.ofSeconds(10)).until(() -> received.size() == 1);
            assertThat(redis.opsForStream().pending(key, "g").getTotalPendingMessages()).isZero();
        } finally {
            restarted.stop();
            redis.delete(key);
        }
    }

    @Test
    void aPubSubEventReachesTheHandler() throws Exception {
        String channel = "tsk:auth:test:" + UUID.randomUUID();
        RedisMessageListenerContainer container = new RedisMessageListenerContainer();
        container.setConnectionFactory(factory);
        container.addMessageListener(new TskRedisPubSubEventListener(dispatcher), new ChannelTopic(channel));
        container.afterPropertiesSet();
        container.start();
        try {
            TskBrokerAuthEventPublisher publisher = new TskBrokerAuthEventPublisher(
                    new TskRedisPubSubEventSender(redis, channel), mapper, "tsk-auth:test");
            // A subscription takes a moment to become active; publish until the handler sees one.
            await().atMost(Duration.ofSeconds(10)).pollInterval(Duration.ofMillis(200)).until(() -> {
                publisher.publish(login("user-9"));
                return !received.isEmpty();
            });
            assertThat(received.get(0).aggregateId()).isEqualTo("user-9");
        } finally {
            container.stop();
            container.destroy();
        }
    }
}
