package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.TokenCutoffStore;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class TokenCutoffPolicyTest {

    static class MutableClock extends Clock {
        Instant now = Instant.parse("2026-10-02T10:00:00Z");
        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    static class MemoryStore implements TokenCutoffStore {
        final Map<String, Instant> map = new HashMap<>();
        final AtomicInteger reads = new AtomicInteger();
        boolean failReads;
        @Override public Optional<Instant> findCutoff(String userId) {
            reads.incrementAndGet();
            if (failReads) throw new IllegalStateException("db down");
            return Optional.ofNullable(map.get(userId));
        }
        @Override public void setCutoff(String userId, Instant cutoff) { map.put(userId, cutoff); }
    }

    private final MutableClock clock = new MutableClock();
    private final MemoryStore store = new MemoryStore();
    private final TokenCutoffPolicy policy = new TokenCutoffPolicy(store, clock);

    private Date issuedAt(Instant i) { return Date.from(i); }

    @Test
    void withoutACutoffNothingIsVoid() {
        assertThat(policy.isVoid("u1", issuedAt(clock.now))).isFalse();
    }

    @Test
    void afterARevokeEarlierTokensAreVoidAndLaterOnesAreNot() {
        Instant before = clock.now.minusSeconds(30);
        policy.revokeAllTokens("u1");
        assertThat(policy.isVoid("u1", issuedAt(before))).isTrue();
        assertThat(policy.isVoid("u1", before.getEpochSecond())).isTrue();              // epoch seconds as a Number
        assertThat(policy.isVoid("u1", issuedAt(clock.now))).isTrue();                  // same second: also void
        assertThat(policy.isVoid("u1", issuedAt(clock.now.plusSeconds(2)))).isFalse();  // a new sign-in works
    }

    @Test
    void aTokenWithoutAnIssuedAtIsVoidOnceACutoffExists() {
        assertThat(policy.isVoid("u1", null)).isFalse();
        policy.revokeAllTokens("u1");
        assertThat(policy.isVoid("u1", null)).isTrue();
        assertThat(policy.isVoid("u1", "yesterday")).isTrue();
    }

    @Test
    void otherUsersAreUnaffected() {
        policy.revokeAllTokens("u1");
        assertThat(policy.isVoid("u2", issuedAt(clock.now.minusSeconds(60)))).isFalse();
        assertThat(policy.isVoid(null, issuedAt(clock.now.minusSeconds(60)))).isFalse();
    }

    @Test
    void theRevokeIsPersistedSoOtherInstancesSeeIt() {
        policy.revokeAllTokens("u1");
        assertThat(store.map).containsKey("u1");
        TokenCutoffPolicy other = new TokenCutoffPolicy(store, clock);
        assertThat(other.isVoid("u1", issuedAt(clock.now.minusSeconds(5)))).isTrue();
    }

    @Test
    void readsAreCachedBrieflyThenRefreshed() {
        policy.isVoid("u1", issuedAt(clock.now));
        policy.isVoid("u1", issuedAt(clock.now));
        policy.isVoid("u1", issuedAt(clock.now));
        assertThat(store.reads.get()).isEqualTo(1);
        // another instance revokes: this one notices after the cache window
        store.map.put("u1", clock.now.plusSeconds(1));
        assertThat(policy.isVoid("u1", issuedAt(clock.now.minusSeconds(10)))).isFalse();
        clock.now = clock.now.plus(Duration.ofSeconds(6));
        assertThat(policy.isVoid("u1", issuedAt(clock.now.minusSeconds(10)))).isTrue();
    }

    @Test
    void aStoreOutageDoesNotLockEveryoneOut() {
        store.failReads = true;
        assertThat(policy.isVoid("u1", issuedAt(clock.now.minusSeconds(60)))).isFalse();
    }

    @Test
    void withoutAStoreItIsAnInertNoOp() {
        TokenCutoffPolicy off = TokenCutoffPolicy.off();
        assertThat(off.isActive()).isFalse();
        off.revokeAllTokens("u1");
        assertThat(off.isVoid("u1", issuedAt(clock.now.minusSeconds(60)))).isFalse();
        assertThat(policy.isActive()).isTrue();
    }
}
