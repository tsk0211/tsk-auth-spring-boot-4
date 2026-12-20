package dev.tsk.auth.autoconfigure.security;

import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AttemptTrackerTest {

    // ── in memory ─────────────────────────────────────────────────────────────

    @Test
    void locksAfterTheLimitAndASuccessClearsIt() {
        InMemoryAttemptTracker tracker = new InMemoryAttemptTracker(3, Duration.ofMinutes(5));

        tracker.recordFailure("u");
        tracker.recordFailure("u");
        assertThat(tracker.isLocked("u")).isFalse();
        tracker.recordFailure("u");
        assertThat(tracker.isLocked("u")).isTrue();
        assertThat(tracker.isLocked("other")).isFalse();

        tracker.recordSuccess("u");
        assertThat(tracker.isLocked("u")).isFalse();
    }

    @Test
    void aLockEndsWhenItsTimeIsUp() throws InterruptedException {
        InMemoryAttemptTracker tracker = new InMemoryAttemptTracker(2, Duration.ofMillis(20));
        tracker.recordFailure("u");
        tracker.recordFailure("u");
        assertThat(tracker.isLocked("u")).isTrue();

        Thread.sleep(40);

        assertThat(tracker.isLocked("u")).isFalse();
        tracker.recordFailure("u");
        tracker.recordFailure("u");
        assertThat(tracker.isLocked("u")).isTrue();
    }

    @Test
    void aFullMapDropsUnlockedAndExpiredEntriesButKeepsLiveLocks() throws InterruptedException {
        InMemoryAttemptTracker tracker = new InMemoryAttemptTracker(2, Duration.ofHours(1));
        tracker.recordFailure("locked");
        tracker.recordFailure("locked");
        for (int i = 0; i < 100_000; i++) tracker.recordFailure("k" + i);

        tracker.recordFailure("k0");   // over the limit: unlocked entries are dropped first

        assertThat(tracker.isLocked("locked")).isTrue();
        tracker.recordFailure("k1");
        assertThat(tracker.isLocked("k1")).isFalse();   // its earlier failure was dropped
    }

    // ── Redis ─────────────────────────────────────────────────────────────────

    @SuppressWarnings("unchecked")
    private static StringRedisTemplate redis(ValueOperations<String, String> ops) {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        when(redis.opsForValue()).thenReturn(ops);
        return redis;
    }

    @Test
    @SuppressWarnings("unchecked")
    void redisLocksOnTheLimitAndKeepsTheCountWindow() {
        ValueOperations<String, String> ops = mock(ValueOperations.class);
        StringRedisTemplate redis = redis(ops);
        RedisAttemptTracker tracker = new RedisAttemptTracker(redis, 3, Duration.ofMinutes(5), Duration.ofMinutes(15));

        when(ops.increment("tsk:auth:count:u")).thenReturn(2L);
        tracker.recordFailure("u");
        verify(ops, never()).setIfAbsent(anyString(), anyString(), org.mockito.ArgumentMatchers.any(Duration.class));
        verify(redis).expire("tsk:auth:count:u", Duration.ofMinutes(15));

        when(ops.increment("tsk:auth:count:u")).thenReturn(3L);
        when(ops.setIfAbsent("tsk:auth:lock:u", "1", Duration.ofMinutes(5))).thenReturn(true);
        tracker.recordFailure("u");
        verify(ops).setIfAbsent("tsk:auth:lock:u", "1", Duration.ofMinutes(5));

        when(ops.increment("tsk:auth:count:u")).thenReturn(4L);
        when(ops.setIfAbsent("tsk:auth:lock:u", "1", Duration.ofMinutes(5))).thenReturn(false);
        tracker.recordFailure("u");   // already locked: the lock is not extended

        when(redis.hasKey("tsk:auth:lock:u")).thenReturn(true);
        assertThat(tracker.isLocked("u")).isTrue();

        tracker.recordSuccess("u");
        verify(redis).delete("tsk:auth:count:u");
        verify(redis).delete("tsk:auth:lock:u");
    }

    @Test
    @SuppressWarnings("unchecked")
    void aRedisOutageNeverLocksAnyoneOutOrThrows() {
        ValueOperations<String, String> ops = mock(ValueOperations.class);
        StringRedisTemplate redis = redis(ops);
        RuntimeException down = new IllegalStateException("redis down");
        when(redis.hasKey(anyString())).thenThrow(down);
        when(ops.increment(anyString())).thenThrow(down);
        when(redis.delete(anyString())).thenThrow(down);
        RedisAttemptTracker tracker = new RedisAttemptTracker(redis, 1, Duration.ofMinutes(5), Duration.ofMinutes(15));

        assertThat(tracker.isLocked("u")).isFalse();
        tracker.recordFailure("u");
        tracker.recordSuccess("u");
    }
}
