package dev.tsk.auth.mailer;

import dev.tsk.auth.mailer.unsubscribe.UnsubscribeTokens;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class UnsubscribeTokensTest {

    private final Fixtures.MutableClock clock = new Fixtures.MutableClock(Instant.parse("2026-10-02T10:00:00Z"));
    private final UnsubscribeTokens tokens = new UnsubscribeTokens(Fixtures.KEY, clock);

    @Test
    void aGenuineTokenYieldsTheUser() {
        String t = tokens.create("user:42|x", Duration.ofDays(30));
        assertThat(tokens.verify(t)).contains("user:42|x");
        assertThat(t).doesNotContain("user:42");   // the id is encoded, not readable in the link
    }

    @Test
    void anExpiredTokenIsRefused() {
        String t = tokens.create("u1", Duration.ofDays(1));
        clock.advance(Duration.ofDays(1).plusSeconds(1));
        assertThat(tokens.verify(t)).isEmpty();
    }

    @Test
    void aTamperedUserIdOrExpiryIsRefused() {
        String t = tokens.create("u1", Duration.ofDays(1));
        String[] p = t.split("\\.");
        String otherUser = Base64.getUrlEncoder().withoutPadding().encodeToString("u2".getBytes());
        assertThat(tokens.verify(p[0] + "." + otherUser + "." + p[2] + "." + p[3])).isEmpty();
        long farFuture = Long.parseLong(p[2]) + 10_000_000;
        assertThat(tokens.verify(p[0] + "." + p[1] + "." + farFuture + "." + p[3])).isEmpty();
        assertThat(tokens.verify(p[0] + "." + p[1] + "." + p[2] + "." + p[3].substring(1) + "A")).isEmpty();
    }

    @Test
    void aTokenFromAnotherKeyIsRefused() {
        UnsubscribeTokens other = new UnsubscribeTokens("another-key-another-key-another-key".getBytes(), clock);
        assertThat(tokens.verify(other.create("u1", Duration.ofDays(1)))).isEmpty();
    }

    @Test
    void garbageIsRefusedWithoutThrowing() {
        for (String junk : new String[]{null, "", "  ", "v1", "v1.a.b", "v1.a.b.c.d", "v2.a.1.c", "v1.%%%.9999999999.x",
                "v1.dTE.notanumber.x", "x".repeat(600)}) {
            assertThat(tokens.verify(junk)).as(String.valueOf(junk)).isEmpty();
        }
    }

    @Test
    void aKeyForAnotherPurposeCannotForgeATokenForThisOne() {
        // Same master secret, different derived purpose key: tokens are not interchangeable.
        byte[] unsubKey = dev.tsk.auth.mailer.support.Tokens.deriveKey(Base64.getEncoder().encodeToString("master-secret-master-secret-1234".getBytes()), "tsk-auth/email-unsubscribe/v1");
        byte[] codeKey = dev.tsk.auth.mailer.support.Tokens.deriveKey(Base64.getEncoder().encodeToString("master-secret-master-secret-1234".getBytes()), "tsk-auth/email-verification/code/v1");
        assertThat(unsubKey).isNotEqualTo(codeKey);
        assertThat(new UnsubscribeTokens(unsubKey, clock).verify(new UnsubscribeTokens(codeKey, clock).create("u1", Duration.ofDays(1)))).isEmpty();
    }

    @Test
    void needsAKey() {
        assertThatThrownBy(() -> new UnsubscribeTokens(new byte[0], clock)).isInstanceOf(IllegalArgumentException.class);
    }
}
