package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.RateLimiter;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/** Forgetting a key's count, which unlocking an account relies on. */
class RateLimiterResetTest {

    @Test
    void inMemoryResetStartsAFreshWindow() {
        InMemoryRateLimiter limiter = new InMemoryRateLimiter();
        for (int i = 0; i < 3; i++) limiter.tryAcquire("k", 3, Duration.ofHours(1));
        assertThat(limiter.peek("k", 3, Duration.ofHours(1)).allowed()).isFalse();

        limiter.reset("k");

        assertThat(limiter.peek("k", 3, Duration.ofHours(1)).allowed()).isTrue();
    }

    @Test
    void redisResetDeletesTheKeyAndSurvivesAnOutage() {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        RedisRateLimiter limiter = new RedisRateLimiter(redis);
        limiter.reset("k");
        verify(redis).delete("tsk:auth:rate:k");

        doThrow(new IllegalStateException("down")).when(redis).delete("tsk:auth:rate:j");
        assertThatCode(() -> limiter.reset("j")).doesNotThrowAnyException();
    }

    @Test
    void aLimiterWithoutResetKeepsCounting() {
        RateLimiter custom = (key, limit, window) -> RateLimiter.Decision.allow();
        assertThatCode(() -> custom.reset("k")).doesNotThrowAnyException();
    }
}
