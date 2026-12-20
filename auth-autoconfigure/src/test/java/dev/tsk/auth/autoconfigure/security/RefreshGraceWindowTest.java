package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.SessionStore;
import io.lettuce.core.RedisURI;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The refresh grace window (#10), decided on the server by each reuse detector. */
class RefreshGraceWindowTest {

    /** A clock the test moves by hand. */
    static final class TestClock extends Clock {
        private Instant now = Instant.parse("2026-12-11T10:00:00Z");
        void advance(Duration d) { now = now.plus(d); }
        @Override public Instant instant() { return now; }
        @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
    }

    @Nested
    class InMemory {
        private final TestClock clock = new TestClock();
        private final InMemoryRefreshTokenReuseDetector detector =
                new InMemoryRefreshTokenReuseDetector(Duration.ofSeconds(10), clock);

        @Test
        void twoRefreshesWithTheSameTokenAtOnceAreBothHonest() {
            assertThat(detector.tryAdvance("s", 0)).isTrue();
            assertThat(detector.tryAdvance("s", 0)).isFalse();
            assertThat(detector.isRecentlySuperseded("s", 0)).isTrue();
        }

        @Test
        void aRetryWithinTheWindowIsHonestAndOneAfterItIsReuse() {
            detector.tryAdvance("s", 0);
            clock.advance(Duration.ofSeconds(10));
            assertThat(detector.isRecentlySuperseded("s", 0)).isTrue();
            clock.advance(Duration.ofMillis(1));
            assertThat(detector.isRecentlySuperseded("s", 0)).isFalse();
        }

        @Test
        void onlyTheTokenReplacedLastGetsGrace() {
            detector.tryAdvance("s", 0);
            detector.tryAdvance("s", 1);
            assertThat(detector.isRecentlySuperseded("s", 1)).isTrue();
            assertThat(detector.isRecentlySuperseded("s", 0)).isFalse();   // two rotations old: reuse
        }

        @Test
        void aGraceRefreshDoesNotMoveTheWindow() {
            detector.tryAdvance("s", 0);
            clock.advance(Duration.ofSeconds(8));
            assertThat(detector.tryAdvance("s", 0)).isFalse();
            assertThat(detector.isRecentlySuperseded("s", 0)).isTrue();
            clock.advance(Duration.ofSeconds(8));                          // 16s after the real rotation
            assertThat(detector.isRecentlySuperseded("s", 0)).isFalse();
        }

        @Test
        void zeroSwitchesTheGraceOff() {
            var strict = new InMemoryRefreshTokenReuseDetector(Duration.ZERO, clock);
            strict.tryAdvance("s", 0);
            assertThat(strict.isRecentlySuperseded("s", 0)).isFalse();
        }

        @Test
        void unknownOrForgottenSessionsGetNoGrace() {
            assertThat(detector.isRecentlySuperseded("nobody", 0)).isFalse();
            detector.tryAdvance("s", 0);
            detector.forget("s");
            assertThat(detector.isRecentlySuperseded("s", 0)).isFalse();
        }

        @Test
        void manyConcurrentRefreshesWithOneTokenAdvanceExactlyOnceAndAllFallInTheWindow() throws Exception {
            var real = new InMemoryRefreshTokenReuseDetector(Duration.ofSeconds(10));
            int callers = 16;
            ExecutorService pool = Executors.newFixedThreadPool(callers);
            CountDownLatch start = new CountDownLatch(1);
            try {
                java.util.List<Future<Boolean>> results = new java.util.ArrayList<>();
                for (int i = 0; i < callers; i++) {
                    results.add(pool.submit(() -> { start.await(); return real.tryAdvance("s", 0); }));
                }
                start.countDown();
                int advanced = 0;
                for (Future<Boolean> f : results) if (f.get()) advanced++;
                assertThat(advanced).isEqualTo(1);
                assertThat(real.isRecentlySuperseded("s", 0)).isTrue();
            } finally {
                pool.shutdownNow();
            }
        }

        @Test
        void whenFullOnlyTheLeastRecentlyRefreshedSessionsAreDropped() {
            for (int i = 0; i < InMemoryRefreshTokenReuseDetector.MAX_ENTRIES; i++) {
                detector.tryAdvance("old-" + i, 0);
            }
            clock.advance(Duration.ofSeconds(1));
            detector.tryAdvance("old-" + (InMemoryRefreshTokenReuseDetector.MAX_ENTRIES - 1), 1); // refreshed again
            detector.tryAdvance("new", 0);

            assertThat(detector.size()).isLessThanOrEqualTo(InMemoryRefreshTokenReuseDetector.EVICT_TO + 1);
            // the session just refreshed is still tracked, so its old token is still caught
            assertThat(detector.tryAdvance("old-" + (InMemoryRefreshTokenReuseDetector.MAX_ENTRIES - 1), 0)).isFalse();
            assertThat(detector.tryAdvance("new", 0)).isFalse();
        }
    }

    @Nested
    class OnTheSessionRow {
        private final TestClock clock = new TestClock();
        private final SessionStore store = mock(SessionStore.class);

        @Test
        void itAsksTheStoreWhetherTheVersionMovedWithinTheWindow() {
            when(store.supportsRefreshVersions()).thenReturn(true);
            when(store.wasRefreshVersionAdvancedSince("s", 0, clock.instant().minusSeconds(10))).thenReturn(true);
            var detector = new SessionStoreRefreshTokenReuseDetector(store, Duration.ofSeconds(10), clock);

            assertThat(detector.isRecentlySuperseded("s", 0)).isTrue();
            assertThat(detector.isRecentlySuperseded("s", 1)).isFalse();
        }

        @Test
        void zeroSwitchesTheGraceOffWithoutAQuery() {
            when(store.supportsRefreshVersions()).thenReturn(true);
            var detector = new SessionStoreRefreshTokenReuseDetector(store, Duration.ZERO, clock);

            assertThat(detector.isRecentlySuperseded("s", 0)).isFalse();
            verify(store, never()).wasRefreshVersionAdvancedSince(eq("s"), eq(0L), org.mockito.ArgumentMatchers.any());
        }
    }

    /**
     * Runs the Lua scripts against a real Redis: required at TSK_TEST_REDIS_HOST when that is set (CI), otherwise used
     * on localhost:6379 when one is running and skipped when not. The
     * window is measured by the Redis server's clock, so these use a short real window.
     */
    @Nested
    class OnRedis {
        private static LettuceConnectionFactory factory;
        private static StringRedisTemplate redis;

        @BeforeAll
        static void connect() {
            // CI sets TSK_TEST_REDIS_HOST and then a missing Redis fails the build; locally the tests skip without one.
            String required = System.getenv("TSK_TEST_REDIS_HOST");
            String host = required == null || required.isBlank() ? "localhost" : required.trim();
            boolean up;
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress(host, RedisURI.DEFAULT_REDIS_PORT), 1000);
                up = true;
            } catch (Exception e) {
                up = false;
            }
            if (!up && required != null && !required.isBlank()) {
                throw new IllegalStateException("TSK_TEST_REDIS_HOST is set but no Redis answers on " + host + ":6379");
            }
            assumeTrue(up, "no Redis on localhost:6379");
            factory = new LettuceConnectionFactory(new RedisStandaloneConfiguration(host, RedisURI.DEFAULT_REDIS_PORT));
            factory.afterPropertiesSet();
            factory.start();
            redis = new StringRedisTemplate(factory);
        }

        @AfterAll
        static void close() {
            if (factory != null) factory.destroy();
        }

        private String session() {
            return "grace-test-" + UUID.randomUUID();
        }

        @Test
        void sameTokenTwiceWithinTheWindowIsHonestAndAfterItIsReuse() throws Exception {
            var detector = new RedisRefreshTokenReuseDetector(redis, Duration.ofDays(1), Duration.ofMillis(400));
            String s = session();
            assertThat(detector.tryAdvance(s, 0)).isTrue();
            assertThat(detector.tryAdvance(s, 0)).isFalse();
            assertThat(detector.isRecentlySuperseded(s, 0)).isTrue();
            assertThat(detector.isRecentlySuperseded(s, 1)).isFalse();
            assertThat(detector.tryAdvance(s, 1)).isTrue();
            assertThat(detector.isRecentlySuperseded(s, 0)).isFalse();     // two rotations old
            Thread.sleep(600);
            assertThat(detector.isRecentlySuperseded(s, 1)).isFalse();     // past the window
            assertThat(detector.tryAdvance(s, 2)).isTrue();
            detector.forget(s);
        }

        @Test
        void aKeyWrittenByTheOlderFormatStillWorksButHasNoGrace() {
            var detector = new RedisRefreshTokenReuseDetector(redis, Duration.ofDays(1), Duration.ofSeconds(10));
            String s = session();
            redis.opsForValue().set("tsk:auth:refreshver:" + s, "4", Duration.ofMinutes(1));
            assertThat(detector.isRecentlySuperseded(s, 3)).isFalse();
            assertThat(detector.tryAdvance(s, 3)).isFalse();
            assertThat(detector.tryAdvance(s, 4)).isTrue();
            assertThat(redis.opsForValue().get("tsk:auth:refreshver:" + s)).startsWith("5:");
            assertThat(detector.isRecentlySuperseded(s, 4)).isTrue();
            detector.forget(s);
        }
    }
}
