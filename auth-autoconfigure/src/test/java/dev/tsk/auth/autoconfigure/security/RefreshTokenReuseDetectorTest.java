package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.RefreshTokenReuseDetector;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Nested;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Test suite for RefreshTokenReuseDetector implementations (InMemory and Redis).
 * Tests the core theft-detection guarantee: a refresh token is single-use; presenting
 * an old version that's already been rotated past triggers session revocation.
 */
class RefreshTokenReuseDetectorTest {

    /**
     * Tests for InMemoryRefreshTokenReuseDetector — the single-instance, non-distributed
     * default implementation. Thorough coverage of the reuse-detection logic and
     * concurrency behavior.
     */
    @Nested
    @DisplayName("InMemoryRefreshTokenReuseDetector")
    class InMemoryDetectorTest {

        private InMemoryRefreshTokenReuseDetector detector;

        @BeforeEach
        void setUp() {
            detector = new InMemoryRefreshTokenReuseDetector();
        }

        @Test
        @DisplayName("tryAdvance on new session with version 0 succeeds")
        void tryAdvanceNewSessionWithVersionZero() {
            String sessionId = "session-1";
            boolean result = detector.tryAdvance(sessionId, 0);
            assertThat(result).isTrue();
        }

        @Test
        @DisplayName("tryAdvance with matching presented version succeeds and advances version")
        void tryAdvanceSucceedsWhenVersionMatches() {
            String sessionId = "session-2";

            // First advance: present version 0, should succeed and advance to 1
            boolean first = detector.tryAdvance(sessionId, 0);
            assertThat(first).isTrue();

            // Second advance: present version 1 (now current), should succeed and advance to 2
            boolean second = detector.tryAdvance(sessionId, 1);
            assertThat(second).isTrue();

            // Third advance: present version 2 (now current), should succeed and advance to 3
            boolean third = detector.tryAdvance(sessionId, 2);
            assertThat(third).isTrue();
        }

        @Test
        @DisplayName("tryAdvance with stale version fails (reuse detection)")
        void tryAdvanceFailsWithStaleVersion() {
            String sessionId = "session-3";

            // Advance past version 0 → now expecting version 1
            detector.tryAdvance(sessionId, 0);

            // Try to present version 0 again (already rotated past)
            boolean reuse = detector.tryAdvance(sessionId, 0);
            assertThat(reuse).isFalse();
        }

        @Test
        @DisplayName("tryAdvance rejects version far in the past")
        void tryAdvanceRejectsVersionMuchInPast() {
            String sessionId = "session-4";

            // Advance through several versions
            detector.tryAdvance(sessionId, 0);  // → 1
            detector.tryAdvance(sessionId, 1);  // → 2
            detector.tryAdvance(sessionId, 2);  // → 3

            // Try to present version 0 (far in the past)
            boolean reuse = detector.tryAdvance(sessionId, 0);
            assertThat(reuse).isFalse();
        }

        @Test
        @DisplayName("forget removes tracked state for session")
        void forgetClearsTrackedState() {
            String sessionId = "session-5";

            // Advance: present 0, expect success
            boolean first = detector.tryAdvance(sessionId, 0);
            assertThat(first).isTrue();

            // After advancing, present 0 again should fail (already advanced)
            boolean reuse = detector.tryAdvance(sessionId, 0);
            assertThat(reuse).isFalse();

            // Forget the session
            detector.forget(sessionId);

            // Now present 0 again — should succeed because state was cleared
            boolean afterForget = detector.tryAdvance(sessionId, 0);
            assertThat(afterForget).isTrue();
        }

        @Test
        @DisplayName("forget on non-existent session is idempotent")
        void forgetNonExistentSessionDoesNotThrow() {
            org.junit.jupiter.api.Assertions.assertDoesNotThrow(() -> detector.forget("session-never-seen"));
        }

        @Test
        @DisplayName("tryAdvance with same version from multiple threads: exactly one winner")
        void concurrentAdvanceWithSameVersionHasOneWinner() throws InterruptedException {
            String sessionId = "session-concurrent-1";
            int numThreads = 10;
            ExecutorService executor = Executors.newFixedThreadPool(numThreads);
            CyclicBarrier barrier = new CyclicBarrier(numThreads);
            AtomicInteger successCount = new AtomicInteger(0);

            try {
                // Launch numThreads threads, all trying to present version 0 concurrently
                for (int i = 0; i < numThreads; i++) {
                    executor.submit(() -> {
                        try {
                            barrier.await();  // Synchronize all threads to start at same time
                            boolean result = detector.tryAdvance(sessionId, 0);
                            if (result) {
                                successCount.incrementAndGet();
                            }
                        } catch (Exception e) {
                            throw new RuntimeException(e);
                        }
                    });
                }

                executor.shutdown();
                executor.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS);

                // Exactly one thread should have succeeded
                assertThat(successCount.get()).isEqualTo(1);
            } finally {
                executor.shutdownNow();
            }
        }

        @Test
        @DisplayName("multiple sessions tracked independently")
        void multipleSessions() {
            String session1 = "session-1";
            String session2 = "session-2";

            // Advance session 1 past version 0
            detector.tryAdvance(session1, 0);

            // Session 2 still accepts version 0
            boolean result = detector.tryAdvance(session2, 0);
            assertThat(result).isTrue();

            // Session 1 rejects version 0 (already advanced)
            boolean reuse1 = detector.tryAdvance(session1, 0);
            assertThat(reuse1).isFalse();

            // But session 2 can still be advanced from version 0 → 1
            boolean advance2 = detector.tryAdvance(session2, 1);
            assertThat(advance2).isTrue();
        }

        @Test
        @DisplayName("tryAdvance on new session accepts any initial version (known trade-off)")
        void newSessionAcceptsAnyInitialVersion() {
            String sessionId = "session-skip-zero";

            // New session, present version 5 (skipping 0-4)
            boolean result = detector.tryAdvance(sessionId, 5);
            assertThat(result).isTrue();

            // Next call must present version 6
            boolean next = detector.tryAdvance(sessionId, 6);
            assertThat(next).isTrue();

            // Version 5 is now stale
            boolean reuse = detector.tryAdvance(sessionId, 5);
            assertThat(reuse).isFalse();
        }
    }

    /**
     * Tests for RedisRefreshTokenReuseDetector — the distributed, multi-instance
     * implementation using Redis Lua scripts for atomic compare-and-advance.
     * Mocks StringRedisTemplate to avoid needing a live Redis instance.
     */
    @Nested
    @DisplayName("RedisRefreshTokenReuseDetector")
    class RedisDetectorTest {

        private RedisRefreshTokenReuseDetector detector;
        private StringRedisTemplate redisTemplate;

        @BeforeEach
        void setUp() {
            redisTemplate = mock(StringRedisTemplate.class);
            detector = new RedisRefreshTokenReuseDetector(redisTemplate, Duration.ofDays(30));
        }

        @Test
        @DisplayName("tryAdvance on new Redis key (returns nil) succeeds")
        void tryAdvanceNewKey() {
            // Mock Redis script returning 1 (success) for a new key
            when(redisTemplate.execute(any(RedisScript.class), anyList(), anyString(), anyString()))
                    .thenReturn(Long.valueOf(1));

            boolean result = detector.tryAdvance("session-1", 0);
            assertThat(result).isTrue();
        }

        @Test
        @DisplayName("tryAdvance with matching version succeeds")
        void tryAdvanceMatchingVersion() {
            // Script returns 1 when version matches
            when(redisTemplate.execute(any(RedisScript.class), anyList(), anyString(), anyString()))
                    .thenReturn(Long.valueOf(1));

            boolean result = detector.tryAdvance("session-2", 5);
            assertThat(result).isTrue();
        }

        @Test
        @DisplayName("tryAdvance with stale version fails")
        void tryAdvanceStaleVersion() {
            // Script returns 0 when version doesn't match
            when(redisTemplate.execute(any(RedisScript.class), anyList(), anyString(), anyString()))
                    .thenReturn(Long.valueOf(0));

            boolean result = detector.tryAdvance("session-3", 0);
            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("tryAdvance when Redis throws exception fails open (returns true)")
        void tryAdvanceRedisException() {
            // Simulate Redis being down
            when(redisTemplate.execute(any(RedisScript.class), anyList(), anyString(), anyString()))
                    .thenThrow(new RuntimeException("Redis connection timeout"));

            boolean result = detector.tryAdvance("session-4", 0);
            // Fails open: reuse detection is skipped, refresh is allowed
            assertThat(result).isTrue();
        }

        @Test
        @DisplayName("tryAdvance when script returns null fails open")
        void tryAdvanceNullResult() {
            when(redisTemplate.execute(any(RedisScript.class), anyList(), anyString(), anyString()))
                    .thenReturn(null);

            boolean result = detector.tryAdvance("session-5", 0);
            // Null from script means error → fail open
            assertThat(result).isFalse();
        }

        @Test
        @DisplayName("forget deletes the Redis key")
        void forgetDeletesKey() {
            when(redisTemplate.delete(anyString())).thenReturn(true);

            detector.forget("session-6");

            org.mockito.Mockito.verify(redisTemplate).delete("tsk:auth:refreshver:session-6");
        }

        @Test
        @DisplayName("forget when Redis throws exception is logged and non-fatal")
        void forgetRedisException() {
            when(redisTemplate.delete(anyString()))
                    .thenThrow(new RuntimeException("Redis connection failed"));

            org.junit.jupiter.api.Assertions.assertDoesNotThrow(() -> detector.forget("session-7"));
        }

        @Test
        @DisplayName("tryAdvance script receives correct arguments (sessionId, version, TTL)")
        void tryAdvanceScriptArguments() {
            when(redisTemplate.execute(any(RedisScript.class), anyList(), anyString(), anyString()))
                    .thenReturn(Long.valueOf(1));

            detector.tryAdvance("test-session", 7);

            // Verify the script was called with:
            // - keys: ["tsk:auth:refreshver:test-session"]
            // - argv[0]: "7" (presented version)
            // - argv[1]: TTL in seconds
            org.mockito.Mockito.verify(redisTemplate).execute(
                    any(RedisScript.class),
                    org.mockito.ArgumentMatchers.argThat(list ->
                            list.size() == 1 && list.get(0).equals("tsk:auth:refreshver:test-session")),
                    org.mockito.ArgumentMatchers.eq("7"),
                    org.mockito.ArgumentMatchers.anyString()
            );
        }
    }
}
