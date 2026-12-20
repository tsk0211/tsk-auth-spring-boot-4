package dev.tsk.auth.core.mfa;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskCodeMfaProviderTest {

    private static final byte[] KEY = "a-master-secret-of-enough-length".getBytes(StandardCharsets.UTF_8);

    /** Delivers to a list; a destination containing "down" can't be reached. */
    static final class Pager extends TskCodeMfaProvider {
        final List<String> sent = new ArrayList<>();

        Pager(Clock clock, long cooldownSeconds) {
            super(new MfaFakes.Factors(), KEY, "pager", "pager", 10, 3, cooldownSeconds, clock);
        }

        @Override public String mfaType() { return "PAGER"; }

        @Override protected String destination(BaseUser user, String requested) {
            if (requested == null) throw new FactorException(FactorException.Reason.INVALID_STATE, "pager needed");
            return requested.trim();
        }

        @Override protected String masked(String destination) { return "**" + destination.substring(destination.length() - 2); }

        @Override protected String labelPrefix() { return "Pager "; }

        @Override protected boolean deliver(Factor factor, String destination, String binding, boolean persist) {
            if (destination.contains("down")) return false;
            return codes.issue(factor, binding, persist, () -> "123456", sent::add);
        }
    }

    private final Clock clock = Clock.fixed(Instant.parse("2026-12-19T10:00:00Z"), ZoneOffset.UTC);

    private static Factor factor() {
        Factor f = new Factor();
        f.setId("F1");
        f.setUserId("u1");
        return f;
    }

    @Test
    void enrollmentStoresTheDestinationLabelsItAndChecksTheCode() {
        Pager pager = new Pager(clock, 0);
        Factor f = factor();

        Map<String, Object> out = pager.beginEnrollment(new BaseUser(), f, Map.of("pager", " 5551234 "));

        assertThat(out).containsEntry("pager", "**34").containsEntry("expiresInSeconds", 600L);
        assertThat(f.data("pager")).isEqualTo("5551234");
        assertThat(f.getLabel()).isEqualTo("Pager **34");
        assertThat(pager.sendsMessages()).isTrue();
        assertThat(pager.confirmEnrollment(null, f, "000000")).isFalse();
        assertThat(pager.confirmEnrollment(null, f, "123456")).isTrue();
    }

    @Test
    void enrollmentKeepsAnExistingLabelAndFailsWhenTheCodeCannotBeSent() {
        Pager pager = new Pager(clock, 0);
        Factor labelled = factor();
        labelled.setLabel("Desk pager");
        pager.beginEnrollment(new BaseUser(), labelled, Map.of("pager", "5551234"));
        assertThat(labelled.getLabel()).isEqualTo("Desk pager");

        assertThatThrownBy(() -> pager.beginEnrollment(new BaseUser(), factor(), Map.of("pager", "down-99")))
                .isInstanceOf(FactorException.class).hasMessage("The code could not be sent");
        assertThatThrownBy(() -> pager.beginEnrollment(new BaseUser(), factor(), Map.of()))
                .hasMessage("pager needed");
    }

    @Test
    void aSignInCodeIsBoundToItsStateAndAStepUpCodeToNone() {
        Pager pager = new Pager(clock, 0);
        Factor f = factor();
        f.data("pager", "5551234");

        Map<String, Object> out = pager.issueChallenge(null, f, "S1");
        assertThat(out).containsEntry("pager", "**34").containsEntry("sent", true).containsEntry("expiresInSeconds", 600L);
        assertThat(pager.verify(null, f, "123456", "S2")).isFalse();
        assertThat(pager.verify(null, f, "123456", "S1")).isTrue();

        pager.issueChallenge(null, f, null);
        assertThat(pager.verify(null, f, "123456", null)).isTrue();
    }

    @Test
    void aChallengeWithNoDestinationOrDuringTheCooldownSendsNothing() {
        Pager pager = new Pager(clock, 60);
        Factor empty = factor();
        assertThat(pager.issueChallenge(null, empty, "S1"))
                .containsEntry("pager", "").containsEntry("sent", false).doesNotContainKey("expiresInSeconds");

        Factor f = factor();
        f.data("pager", "5551234");
        pager.issueChallenge(null, f, "S1");
        Map<String, Object> again = pager.issueChallenge(null, f, "S1");
        assertThat(again).containsEntry("sent", false).containsEntry("retryAfterSeconds", 61L);
        assertThat(pager.sent).hasSize(1);

        Factor unreachable = factor();
        unreachable.data("pager", "down-99");
        assertThat(pager.issueChallenge(null, unreachable, "S9")).containsEntry("sent", false);
    }
}
