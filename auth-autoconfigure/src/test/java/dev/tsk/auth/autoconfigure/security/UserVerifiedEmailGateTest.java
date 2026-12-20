package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class UserVerifiedEmailGateTest {

    static class MutableClock extends Clock {
        Instant now = Instant.parse("2026-10-03T10:00:00Z");
        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    private final UserStore users = mock(UserStore.class);
    private final MutableClock clock = new MutableClock();
    private final BaseUser owner = new BaseUser();

    private UserVerifiedEmailGate gate(boolean strict, String... required) {
        owner.setId("u1");
        when(users.findById("u1")).thenReturn(Optional.of(owner));
        return new UserVerifiedEmailGate(new VerifiedEmailPolicy(strict, List.of(required), List.of()), users, clock);
    }

    @Test
    void anUnverifiedOwnerIsBlockedOnTheSamePathsAsAJwtUserWould() {
        owner.setEmailVerified(false);
        UserVerifiedEmailGate g = gate(true, "/api/orders/**");
        assertThat(g.blocks("u1", "GET", "/api/orders/1")).isTrue();
        assertThat(g.blocks("u1", "GET", "/api/catalog")).isFalse();
        assertThat(g.blocks("u1", "POST", "/v1/auth/verify-email")).isFalse();   // the exempt paths still win
    }

    @Test
    void aVerifiedOwnerIsNeverBlocked() {
        owner.setEmailVerified(true);
        assertThat(gate(true).blocks("u1", "GET", "/api/orders/1")).isFalse();
    }

    @Test
    void withStrictModeOffNothingIsEvenLookedUp() {
        UserVerifiedEmailGate g = new UserVerifiedEmailGate(VerifiedEmailPolicy.off(), users, clock);
        assertThat(g.blocks("u1", "GET", "/api/orders/1")).isFalse();
        verifyNoInteractions(users);
    }

    @Test
    void theOwnersStateIsCachedBrieflyThenRefreshedSoANewlyVerifiedUserIsLetThrough() {
        owner.setEmailVerified(false);
        UserVerifiedEmailGate g = gate(true);
        for (int i = 0; i < 5; i++) g.blocks("u1", "GET", "/api/x");
        verify(users, times(1)).findById("u1");

        owner.setEmailVerified(true);
        assertThat(g.blocks("u1", "GET", "/api/x")).isTrue();      // still the cached answer
        clock.now = clock.now.plusSeconds(31);
        assertThat(g.blocks("u1", "GET", "/api/x")).isFalse();
    }

    @Test
    void anUnknownOwnerOrNoOwnerIsNotThisGatesCall() {
        UserVerifiedEmailGate g = gate(true);
        when(users.findById("ghost")).thenReturn(Optional.empty());
        assertThat(g.blocks("ghost", "GET", "/api/x")).isFalse();
        assertThat(g.blocks(null, "GET", "/api/x")).isFalse();
    }
}
