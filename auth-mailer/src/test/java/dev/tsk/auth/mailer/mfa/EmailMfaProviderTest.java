package dev.tsk.auth.mailer.mfa;

import dev.tsk.auth.core.mfa.FactorException;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.model.FactorStatus;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.FactorStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EmailMfaProviderTest {

    private static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes();

    private Store store;
    private Mailbox mailbox;
    private MutableClock clock;
    private MfaEmailProperties props;
    private EmailMfaProvider provider;
    private BaseUser user;

    @BeforeEach
    void setUp() {
        store = new Store();
        mailbox = new Mailbox();
        clock = new MutableClock(Instant.parse("2026-01-01T12:00:00Z"));
        props = new MfaEmailProperties();
        provider = new EmailMfaProvider(store, mailbox, props, KEY, clock);
        user = new BaseUser();
        user.setId("u1");
        user.setEmail("Alice@Example.com");
    }

    @Test
    void itNamesItsTypeAndABlankRequestFallsBackToTheAccountAddress() {
        assertThat(provider.mfaType()).isEqualTo(EmailMfaProvider.TYPE);

        Factor f = new Factor();
        f.setId("FB1");
        f.setUserId("u1");
        provider.beginEnrollment(user, f, Map.of("address", " "));
        assertThat(f.data("address")).isEqualTo("Alice@example.com");
    }

    private Factor active() {
        Factor f = new Factor();
        f.setId("FA1");
        f.setUserId("u1");
        f.setType("EMAIL");
        f.setStatus(FactorStatus.ACTIVE);
        f.data("address", "alice@example.com");
        store.save(f);
        return store.byId.get("FA1");
    }

    /** Loads the factor fresh, as the factor service does before every check. */
    private Factor fresh() { return Store.copy(store.byId.get("FA1")); }

    // ── enrolment ──────────────────────────────────────────────────────────────

    @Test
    void enrollmentMailsACodeToTheAccountAddressAndStoresOnlyItsHash() {
        Factor f = new Factor();
        f.setId("FA1");
        f.setUserId("u1");
        f.setType("EMAIL");

        Map<String, Object> setup = provider.beginEnrollment(user, f, Map.of());

        assertThat(mailbox.sent).hasSize(1);
        assertThat(mailbox.sent.get(0).to()).isEqualTo("Alice@example.com");   // domain lower-cased, local part kept
        String code = mailbox.sent.get(0).code();
        assertThat(code).hasSize(6);
        assertThat(f.getData().values()).noneMatch(v -> v.contains(code));
        assertThat(f.data("codeHash")).isNotBlank();
        assertThat((String) setup.get("address")).doesNotContain("alice@").contains("@");
        assertThat(setup).containsEntry("expiresInSeconds", 600L);
        assertThat(f.getLabel()).startsWith("Email ");
    }

    @Test
    void enrollmentCanTargetAnotherAddressAndRejectsABadOne() {
        Factor f = new Factor();
        f.setId("FA1");
        provider.beginEnrollment(user, f, Map.of("address", "work@corp.example"));
        assertThat(mailbox.sent.get(0).to()).isEqualTo("work@corp.example");
        assertThat(f.data("address")).isEqualTo("work@corp.example");

        Factor g = new Factor();
        g.setId("FA2");
        assertThatThrownBy(() -> provider.beginEnrollment(user, g, Map.of("address", "not-an-address")))
                .isInstanceOf(FactorException.class);
    }

    @Test
    void enrollmentFailsWhenTheMailCannotBeSent() {
        mailbox.failing = true;
        Factor f = new Factor();
        f.setId("FA1");
        assertThatThrownBy(() -> provider.beginEnrollment(user, f, Map.of())).isInstanceOf(FactorException.class);
    }

    @Test
    void confirmingWithTheMailedCodeWorksOnceAndIgnoresCaseAndSpaces() {
        Factor f = new Factor();
        f.setId("FA1");
        f.setUserId("u1");
        f.setType("EMAIL");
        provider.beginEnrollment(user, f, Map.of());
        store.save(f);
        String code = mailbox.last().code();

        Factor loaded = fresh();
        assertThat(provider.confirmEnrollment(user, loaded, " " + code.toLowerCase() + " ")).isTrue();
        assertThat(provider.confirmEnrollment(user, fresh(), code)).as("single use").isFalse();
    }

    // ── login ──────────────────────────────────────────────────────────────────

    @Test
    void aLoginChallengeSendsACodeThatOnlyThatLoginCanUseOnce() {
        active();

        Map<String, Object> out = provider.issueChallenge(user, fresh(), "s1");
        String code = mailbox.last().code();

        assertThat(out).containsEntry("sent", true);
        assertThat((String) out.get("address")).contains("@").doesNotContain("alice@");
        assertThat(provider.verify(user, fresh(), code, "s2")).as("another login").isFalse();
        assertThat(provider.verify(user, fresh(), code, null)).as("a step-up").isFalse();
        assertThat(provider.verify(user, fresh(), code, "s1")).isTrue();
        assertThat(provider.verify(user, fresh(), code, "s1")).as("burned after use").isFalse();
    }

    @Test
    void wrongGuessesBurnTheCodeAfterTheLimit() {
        active();
        provider.issueChallenge(user, fresh(), "s1");
        String code = mailbox.last().code();

        for (int i = 0; i < props.getMaxAttempts(); i++) {
            assertThat(provider.verify(user, fresh(), "XXXXXX", "s1")).isFalse();
        }
        assertThat(provider.verify(user, fresh(), code, "s1")).as("the right code is too late").isFalse();
        assertThat(fresh().data("codeHash")).isNull();
    }

    @Test
    void attemptsArePersistedBetweenRequests() {
        active();
        provider.issueChallenge(user, fresh(), "s1");

        provider.verify(user, fresh(), "XXXXXX", "s1");
        provider.verify(user, fresh(), "YYYYYY", "s1");

        assertThat(fresh().data("attempts")).isEqualTo("2");
    }

    @Test
    void anExpiredCodeIsRejected() {
        active();
        provider.issueChallenge(user, fresh(), "s1");
        String code = mailbox.last().code();

        clock.advance(Duration.ofMinutes(props.getCodeExpiryMinutes()).plusSeconds(1));

        assertThat(provider.verify(user, fresh(), code, "s1")).isFalse();
    }

    @Test
    void askingAgainWithinTheCooldownSendsNothingNewButLaterOrAnotherLoginDoes() {
        active();
        provider.issueChallenge(user, fresh(), "s1");

        Map<String, Object> again = provider.issueChallenge(user, fresh(), "s1");
        assertThat(again).containsEntry("sent", false).containsKey("retryAfterSeconds");
        assertThat(mailbox.sent).hasSize(1);

        assertThat(provider.issueChallenge(user, fresh(), "s2")).containsEntry("sent", true);
        assertThat(mailbox.sent).hasSize(2);

        clock.advance(Duration.ofSeconds(props.getResendCooldownSeconds() + 1));
        assertThat(provider.issueChallenge(user, fresh(), "s2")).containsEntry("sent", true);
        assertThat(mailbox.sent).hasSize(3);
    }

    @Test
    void aNewCodeReplacesTheOldOne() {
        active();
        provider.issueChallenge(user, fresh(), "s1");
        String first = mailbox.last().code();
        clock.advance(Duration.ofSeconds(props.getResendCooldownSeconds() + 1));
        provider.issueChallenge(user, fresh(), "s1");
        String second = mailbox.last().code();

        assertThat(second).isNotEqualTo(first);
        assertThat(provider.verify(user, fresh(), first, "s1")).isFalse();
        assertThat(provider.verify(user, fresh(), second, "s1")).isTrue();
    }

    @Test
    void aStepUpChallengeIsBoundToNoLogin() {
        active();
        provider.issueChallenge(user, fresh(), null);
        String code = mailbox.last().code();

        assertThat(provider.verify(user, fresh(), code, "s1")).isFalse();
        assertThat(provider.verify(user, fresh(), code, null)).isTrue();
    }

    @Test
    void aFailedSendIsReportedAndNothingLeaks() {
        active();
        mailbox.failing = true;

        Map<String, Object> out = provider.issueChallenge(user, fresh(), "s1");

        assertThat(out).containsEntry("sent", false);
    }

    @Test
    void blankAndMissingInputIsRejected() {
        active();
        provider.issueChallenge(user, fresh(), "s1");
        assertThat(provider.verify(user, fresh(), "", "s1")).isFalse();
        assertThat(provider.verify(user, fresh(), null, "s1")).isFalse();
        assertThat(provider.verify(user, new Factor(), "ABC234", "s1")).as("a factor with no challenge").isFalse();
    }

    @Test
    void itRefusesToStartWithoutAKey() {
        assertThatThrownBy(() -> new EmailMfaProvider(store, mailbox, props, null, clock))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("master-secret");
    }

    // ── fakes ──────────────────────────────────────────────────────────────────

    record Sent(String to, String code) {}

    static final class Mailbox implements AuthNotificationPort {
        final List<Sent> sent = new ArrayList<>();
        boolean failing;

        Sent last() { return sent.get(sent.size() - 1); }

        @Override public void sendOtp(String destination, String code, OtpChannel channel) {
            if (failing) throw new IllegalStateException("smtp down");
            sent.add(new Sent(destination, code));
        }
        @Override public void sendMagicLink(String email, String link) { throw new UnsupportedOperationException(); }
        @Override public void sendPasswordResetLink(String email, String link) { throw new UnsupportedOperationException(); }
    }

    static final class Store implements FactorStore {
        final Map<String, Factor> byId = new HashMap<>();

        @Override public Factor save(Factor f) { byId.put(f.getId(), copy(f)); return f; }
        @Override public Optional<Factor> findById(String id) { return Optional.ofNullable(byId.get(id)).map(Store::copy); }
        @Override public List<Factor> findByUserId(String userId) { return byId.values().stream().map(Store::copy).toList(); }
        @Override public void deleteById(String id) { byId.remove(id); }
        @Override public void deleteByUserId(String userId) { byId.clear(); }
        @Override public boolean advanceCounter(String id, long value, Instant usedAt) { return false; }
        @Override public void touchLastUsedAt(String id, Instant usedAt) { }

        static Factor copy(Factor f) {
            Factor c = new Factor();
            c.setId(f.getId());
            c.setUserId(f.getUserId());
            c.setType(f.getType());
            c.setStatus(f.getStatus());
            c.setLabel(f.getLabel());
            c.setData(new HashMap<>(f.getData()));
            c.setCounter(f.getCounter());
            return c;
        }
    }

    static final class MutableClock extends Clock {
        private Instant now;
        MutableClock(Instant start) { this.now = start; }
        void advance(Duration d) { now = now.plus(d); }
        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }
}
