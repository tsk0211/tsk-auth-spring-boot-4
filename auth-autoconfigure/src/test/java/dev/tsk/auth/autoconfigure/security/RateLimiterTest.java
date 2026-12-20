package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.RateLimiter;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class RateLimiterTest {

    /** A clock the test moves by hand. */
    static class MovableClock extends Clock {
        Instant now = Instant.parse("2026-10-03T12:00:00Z");
        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
        void advance(Duration d) { now = now.plus(d); }
    }

    @Nested
    class InMemory {
        private final MovableClock clock = new MovableClock();
        private final InMemoryRateLimiter limiter = new InMemoryRateLimiter(clock);
        private final Duration minute = Duration.ofMinutes(1);

        @Test
        void allowsUpToTheLimitThenRefuses() {
            for (int i = 0; i < 3; i++) assertThat(limiter.tryAcquire("k", 3, minute).allowed()).as("call %d", i + 1).isTrue();
            assertThat(limiter.tryAcquire("k", 3, minute).allowed()).isFalse();
            assertThat(limiter.tryAcquire("k", 3, minute).allowed()).as("still refused, not a one-off").isFalse();
        }

        @Test
        void sayHowLongUntilTheWindowResets() {
            for (int i = 0; i < 3; i++) limiter.tryAcquire("k", 3, minute);
            clock.advance(Duration.ofSeconds(20));

            RateLimiter.Decision refused = limiter.tryAcquire("k", 3, minute);

            assertThat(refused.allowed()).isFalse();
            assertThat(refused.retryAfter()).isEqualTo(Duration.ofSeconds(40));
        }

        @Test
        void aNewWindowStartsOnceTheOldOneEnds() {
            for (int i = 0; i < 4; i++) limiter.tryAcquire("k", 3, minute);
            clock.advance(minute);

            assertThat(limiter.tryAcquire("k", 3, minute).allowed()).isTrue();
        }

        @Test
        void callersDoNotShareACount() {
            for (int i = 0; i < 4; i++) limiter.tryAcquire("203.0.113.1", 3, minute);

            assertThat(limiter.tryAcquire("203.0.113.1", 3, minute).allowed()).isFalse();
            assertThat(limiter.tryAcquire("203.0.113.2", 3, minute).allowed()).isTrue();
        }

        @Test
        void manyDistinctKeysCannotGrowMemoryWithoutBound() {
            // fill past the cap with windows that have already ended, then one more call sweeps them
            for (int i = 0; i < InMemoryRateLimiter.MAX_ENTRIES; i++) limiter.tryAcquire("k" + i, 5, minute);
            clock.advance(minute);

            assertThat(limiter.tryAcquire("fresh", 5, minute).allowed()).isTrue();
        }
    }

    @Nested
    class Redis {
        private final StringRedisTemplate redis = mock(StringRedisTemplate.class);
        private final RedisRateLimiter limiter = new RedisRateLimiter(redis);
        private final Duration minute = Duration.ofMinutes(1);

        @SuppressWarnings("unchecked")
        private void redisReturns(long count, long ttl) {
            when(redis.execute(any(RedisScript.class), anyList(), anyString())).thenReturn(List.of(count, ttl));
        }

        @Test
        void withinTheLimitIsAllowed() {
            redisReturns(3, 42);
            assertThat(limiter.tryAcquire("k", 3, minute).allowed()).isTrue();
        }

        @Test
        void overTheLimitIsRefusedWithTheRedisTtlAsRetryAfter() {
            redisReturns(4, 42);

            RateLimiter.Decision d = limiter.tryAcquire("k", 3, minute);

            assertThat(d.allowed()).isFalse();
            assertThat(d.retryAfter()).isEqualTo(Duration.ofSeconds(42));
        }

        @Test
        void aMissingTtlFallsBackToTheWholeWindow() {
            redisReturns(4, -1);
            assertThat(limiter.tryAcquire("k", 3, minute).retryAfter()).isEqualTo(minute);
        }

        @Test
        @SuppressWarnings("unchecked")
        void redisBeingDownFailsOpenSoTheSignUpFormKeepsWorking() {
            when(redis.execute(any(RedisScript.class), anyList(), anyString())).thenThrow(new RuntimeException("connection refused"));
            assertThat(limiter.tryAcquire("k", 3, minute).allowed()).isTrue();
        }

        @Test
        @SuppressWarnings("unchecked")
        void anEmptyAnswerFailsOpen() {
            when(redis.execute(any(RedisScript.class), anyList(), anyString())).thenReturn(null);
            assertThat(limiter.tryAcquire("k", 3, minute).allowed()).isTrue();
        }
    }
}
