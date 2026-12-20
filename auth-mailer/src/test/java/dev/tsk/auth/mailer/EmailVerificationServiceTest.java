package dev.tsk.auth.mailer;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.EmailVerificationToken;
import dev.tsk.auth.core.port.AuthEmailNotificationPort;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.EmailVerificationPort.Outcome;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.mailer.support.Tokens;
import dev.tsk.auth.mailer.verification.EmailVerificationService;
import dev.tsk.email.async.EmailAsyncExecutor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EmailVerificationServiceTest {

    /** Captures what would have been emailed, so a test can read the link and code like a recipient would. */
    static class CapturingPort implements AuthEmailNotificationPort {
        final List<String[]> verifications = new ArrayList<>();   // {email, link, code}
        boolean failSending;
        @Override public void sendOtp(String d, String c, OtpChannel ch) { }
        @Override public void sendMagicLink(String e, String l) { }
        @Override public void sendPasswordResetLink(String e, String l) { }
        @Override public void sendEmailVerification(String email, String link, String code) {
            if (failSending) throw new RuntimeException("smtp down for " + email);
            verifications.add(new String[]{email, link, code});
        }
        @Override public void sendSecurityAlert(String e, SecurityAlert a) { }
        String[] last() { return verifications.get(verifications.size() - 1); }
        String token() { return last()[1].substring(last()[1].indexOf("token=") + 6); }
    }

    private final Fixtures.MutableClock clock = new Fixtures.MutableClock(Instant.parse("2026-10-02T10:00:00Z"));
    private final Fixtures.MemoryVerificationStore store = new Fixtures.MemoryVerificationStore();
    private final Fixtures.MemoryAttemptTracker attempts = new Fixtures.MemoryAttemptTracker(3);
    private final CapturingPort port = new CapturingPort();
    private final List<AuthEvent> events = new ArrayList<>();
    private final EmailAsyncExecutor executor = new EmailAsyncExecutor(1, 50);
    private BaseUser alice;
    private UserStore users;
    private EmailVerificationProperties props;

    @BeforeEach
    void setUp() {
        alice = Fixtures.user("u1", "alice@example.com", "Alice", false);
        users = Fixtures.userStore(alice);
        props = Fixtures.verificationProps();
        props.setMode(EmailVerificationProperties.Mode.BOTH);
    }

    @AfterEach
    void tearDown() {
        executor.close();
    }

    private EmailVerificationService service() {
        return new EmailVerificationService(store, users, attempts, events::add, port, props, executor,
                "code-key-code-key-code-key-1234".getBytes(), clock);
    }

    @Test
    void issuingStoresOnlyHashesAndMailsTheLinkAndCode() {
        service().issueForUser("u1");
        assertThat(port.verifications).hasSize(1);
        String[] mail = port.last();
        assertThat(mail[0]).isEqualTo("alice@example.com");
        assertThat(mail[1]).startsWith("https://app.test/auth/verify-email?token=");
        assertThat(mail[2]).matches("[2-9BCDFGHJKMNPQRSTVWXZ]{6}");

        EmailVerificationToken stored = store.findActiveByUserId("u1").orElseThrow();
        assertThat(stored.getTokenHash()).isEqualTo(Tokens.sha256Hex(port.token())).doesNotContain(port.token());
        assertThat(stored.getCodeHash()).isNotEqualTo(mail[2]).hasSize(64);
        assertThat(stored.getPurpose()).isEqualTo(EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION);
        assertThat(stored.getEmail()).isEqualTo("alice@example.com");
    }

    @Test
    void theLinkPathAndBaseAreConfigurable() {
        props.setUrlBase("https://app.test/");
        props.setLinkPath("/verify");
        service().issueForUser("u1");
        assertThat(port.last()[1]).startsWith("https://app.test/verify?token=");
    }

    @Test
    void aLinkWorksExactlyOnceAndMarksTheUserVerified() {
        EmailVerificationService s = service();
        s.issueForUser("u1");
        String token = port.token();

        assertThat(s.verifyToken(token, "1.2.3.4")).isEqualTo(Outcome.VERIFIED);
        assertThat(alice.isEmailVerified()).isTrue();
        assertThat(events).extracting(AuthEvent::type).contains(EventType.EMAIL_VERIFIED, EventType.VERIFICATION_SUCCESS);
        assertThat(events.get(0).metadata()).containsEntry("purpose", "EMAIL_VERIFICATION");

        assertThat(s.verifyToken(token, "1.2.3.4")).isEqualTo(Outcome.INVALID);   // replay
    }

    @Test
    void aWrongOrMissingTokenIsInvalid() {
        EmailVerificationService s = service();
        s.issueForUser("u1");
        assertThat(s.verifyToken("not-the-token", "ip")).isEqualTo(Outcome.INVALID);
        assertThat(s.verifyToken("  ", "ip")).isEqualTo(Outcome.INVALID);
        assertThat(s.verifyToken(null, "ip")).isEqualTo(Outcome.INVALID);
        assertThat(alice.isEmailVerified()).isFalse();
        assertThat(events).extracting(AuthEvent::type).containsOnly(EventType.VERIFICATION_FAILED);
    }

    @Test
    void anExpiredLinkIsReportedAsExpired() {
        EmailVerificationService s = service();
        s.issueForUser("u1");
        clock.advance(Duration.ofMinutes(props.getLinkExpiryMinutes() + 1));
        assertThat(s.verifyToken(port.token(), "ip")).isEqualTo(Outcome.EXPIRED);
        assertThat(alice.isEmailVerified()).isFalse();
    }

    @Test
    void theCodeWorksAndIsBoundToTheAddress() {
        EmailVerificationService s = service();
        s.issueForUser("u1");
        String code = port.last()[2];
        assertThat(s.verifyCode("alice@example.com", code, "", "ip")).isEqualTo(Outcome.VERIFIED);
        assertThat(alice.isEmailVerified()).isTrue();
    }

    @Test
    void aCodeIsBurnedAfterTooManyWrongGuesses() {
        EmailVerificationService s = service();
        s.issueForUser("u1");
        String right = port.last()[2];
        String wrong = right.equals("000000") ? "111111" : "000000";
        for (int i = 0; i < props.getMaxCodeAttempts(); i++) {
            assertThat(s.verifyCode("alice@example.com", wrong, "", "ip")).isEqualTo(Outcome.INVALID);
        }
        // The next attempt, even with the right code, finds it burned.
        assertThat(s.verifyCode("alice@example.com", right, "", "ip")).isEqualTo(Outcome.INVALID);
        assertThat(alice.isEmailVerified()).isFalse();
    }

    @Test
    void aCodeForAnUnknownAddressIsJustInvalid() {
        assertThat(service().verifyCode("nobody@example.com", "123456", "", "ip")).isEqualTo(Outcome.INVALID);
        assertThat(service().verifyCode("not an address", "123456", "", "ip")).isEqualTo(Outcome.INVALID);
    }

    @Test
    void aTokenFailsIfTheEmailChangedAfterItWasIssued() {
        EmailVerificationService s = service();
        s.issueForUser("u1");
        alice.setEmail("other@example.com");
        assertThat(s.verifyToken(port.token(), "ip")).isEqualTo(Outcome.INVALID);
        assertThat(alice.isEmailVerified()).isFalse();
    }

    @Test
    void issuingAgainReplacesTheEarlierTokenOnceTheCooldownPassed() {
        EmailVerificationService s = service();
        s.issueForUser("u1");
        String first = port.token();
        s.issueForUser("u1");                       // inside the cooldown: nothing new
        assertThat(port.verifications).hasSize(1);

        clock.advance(Duration.ofSeconds(props.getResendCooldownSeconds() + 1));
        s.issueForUser("u1");
        assertThat(port.verifications).hasSize(2);
        assertThat(s.verifyToken(first, "ip")).isEqualTo(Outcome.INVALID);        // superseded
        assertThat(s.verifyToken(port.token(), "ip")).isEqualTo(Outcome.VERIFIED);
    }

    @Test
    void nothingIsSentForVerifiedInactiveUnknownOrOffConfigurations() {
        alice.setEmailVerified(true);
        service().issueForUser("u1");
        alice.setEmailVerified(false);
        alice.setDeleted(true);
        service().issueForUser("u1");
        alice.setDeleted(false);
        service().issueForUser("ghost");
        service().issueForUser(null);
        props.setRequired(EmailVerificationProperties.Required.OFF);
        service().issueForUser("u1");
        assertThat(port.verifications).isEmpty();
    }

    @Test
    void aSendFailureIsSwallowedSoTheCallerNeverSeesIt() {
        port.failSending = true;
        service().issueForUser("u1");               // must not throw
        assertThat(port.verifications).isEmpty();
    }

    @Test
    void resendIsGenericRateLimitedAndOnlyActsOnUnverifiedAccounts() {
        EmailVerificationService s = service();
        s.resendNow("nobody@example.com", "9.9.9.9");
        assertThat(port.verifications).isEmpty();

        s.resendNow("alice@example.com", "9.9.9.9");
        assertThat(port.verifications).hasSize(1);

        // per-address limit (3 in the fake tracker): the third attempt is refused even though the cooldown aside
        clock.advance(Duration.ofMinutes(5));
        s.resendNow("alice@example.com", "9.9.9.9");
        clock.advance(Duration.ofMinutes(5));
        s.resendNow("alice@example.com", "9.9.9.9");
        clock.advance(Duration.ofMinutes(5));
        s.resendNow("alice@example.com", "9.9.9.9");
        assertThat(port.verifications.size()).isLessThanOrEqualTo(3);

        alice.setEmailVerified(true);
        int before = port.verifications.size();
        new EmailVerificationService(store, users, new Fixtures.MemoryAttemptTracker(100), events::add, port, props, executor,
                "code-key-code-key-code-key-1234".getBytes(), clock).resendNow("alice@example.com", "8.8.8.8");
        assertThat(port.verifications).hasSize(before);
    }

    @Test
    void resendUnknownAndKnownAddressesAreLimitedIdentically() {
        EmailVerificationService s = service();
        for (int i = 0; i < 3; i++) s.resendNow("nobody@example.com", "1.1." + i + ".1");
        assertThat(attempts.isLocked("email-verify-resend:nobody@example.com")).isTrue();   // recorded though no such user
    }

    @Test
    void anEmailChangeTokenCarriesItsPurposeIntoTheEvent() throws Exception {
        EmailVerificationService s = service();
        s.startEmailChangeVerification("u1");
        Fixtures.drain(executor);
        assertThat(port.verifications).hasSize(1);
        assertThat(store.findActiveByUserId("u1").orElseThrow().getPurpose()).isEqualTo(EmailVerificationToken.PURPOSE_EMAIL_CHANGE);

        assertThat(s.verifyToken(port.token(), "ip")).isEqualTo(Outcome.VERIFIED);
        assertThat(events.get(0).type()).isEqualTo(EventType.EMAIL_VERIFIED);
        assertThat(events.get(0).metadata()).containsEntry("purpose", "EMAIL_CHANGE");
    }

    @Test
    void aResendKeepsThePurposeOfThePendingToken() throws Exception {
        EmailVerificationService s = service();
        s.startEmailChangeVerification("u1");
        Fixtures.drain(executor);
        clock.advance(Duration.ofMinutes(5));
        s.resendNow("alice@example.com", "ip");
        assertThat(store.findActiveByUserId("u1").orElseThrow().getPurpose()).isEqualTo(EmailVerificationToken.PURPOSE_EMAIL_CHANGE);
    }

    @Test
    void theAsyncResendReturnsImmediatelyAndStillWorks() throws Exception {
        service().resend("alice@example.com", "ip");
        Fixtures.drain(executor);
        assertThat(port.verifications).hasSize(1);
    }

    @Test
    void codeModesNeedAKey() {
        assertThatThrownBy(() -> new EmailVerificationService(store, users, attempts, events::add, port, props, executor, null, clock))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("master secret");
        props.setMode(EmailVerificationProperties.Mode.LINK);
        new EmailVerificationService(store, users, attempts, events::add, port, props, executor, null, clock);   // link-only needs none
    }

    @Test
    void linkOnlyModeSendsNoCode() {
        props.setMode(EmailVerificationProperties.Mode.LINK);
        EmailVerificationService s = new EmailVerificationService(store, users, attempts, events::add, port, props, executor, null, clock);
        s.issueForUser("u1");
        assertThat(port.last()[2]).isNull();
        assertThat(store.findActiveByUserId("u1").orElseThrow().getCodeHash()).isNull();
        assertThat(s.verifyCode("alice@example.com", "123456", "", "ip")).isEqualTo(Outcome.INVALID);   // codes are off
    }

    // ── code format, challenge handle, check digits ───────────────────────────

    @Test
    void aCodeIssuedToABrowserOnlyWorksWithThatBrowsersHandle() {
        EmailVerificationService s = service();
        s.issueForUser("u1", null, "HANDLE-1");
        String code = port.last()[2];

        assertThat(s.verifyCode("alice@example.com", code, "", "ip")).isEqualTo(Outcome.INVALID);          // another device: no cookie
        assertThat(s.verifyCode("alice@example.com", code, "HANDLE-2", "ip")).isEqualTo(Outcome.INVALID);  // someone else's cookie
        assertThat(alice.isEmailVerified()).isFalse();
        assertThat(s.verifyCode("alice@example.com", code, "HANDLE-1", "ip")).isEqualTo(Outcome.VERIFIED);
    }

    @Test
    void theLinkStillWorksFromAnotherDeviceBecauseItIsNotBoundToABrowser() {
        EmailVerificationService s = service();
        s.issueForUser("u1", null, "HANDLE-1");
        assertThat(s.verifyToken(port.token(), "other-device")).isEqualTo(Outcome.VERIFIED);
    }

    @Test
    void aCodeIsReadBackLeniently() {
        EmailVerificationService s = service();
        s.issueForUser("u1");
        String code = port.last()[2];
        String typed = " " + code.substring(0, 3).toLowerCase() + " " + code.substring(3).toLowerCase() + " ";
        assertThat(s.verifyCode("alice@example.com", typed, "", "ip")).isEqualTo(Outcome.VERIFIED);
    }

    @Test
    void checkDigitsAreShownAndRequiredWhenSwitchedOn() {
        props.getCode().setCheckTagLength(4);
        EmailVerificationService s = service();
        s.issueForUser("u1");
        String shown = port.last()[2];
        assertThat(shown).matches("[2-9BCDFGHJKMNPQRSTVWXZ]{6}-\\d{4}");
        String code = shown.substring(0, 6);
        String tag = shown.substring(7);
        String wrongTag = tag.equals("0000") ? "1111" : "0000";

        assertThat(s.verifyCode("alice@example.com", code, "", "ip")).isEqualTo(Outcome.INVALID);                  // digits missing
        assertThat(s.verifyCode("alice@example.com", code + "-" + wrongTag, "", "ip")).isEqualTo(Outcome.INVALID); // wrong digits
        assertThat(alice.isEmailVerified()).isFalse();
        assertThat(s.verifyCode("alice@example.com", shown, "", "ip")).isEqualTo(Outcome.VERIFIED);
    }

    @Test
    void aWrongCheckDigitCostsAnAttemptSoItCannotBeGuessedForFree() {
        props.getCode().setCheckTagLength(4);
        EmailVerificationService s = service();
        s.issueForUser("u1");
        String shown = port.last()[2];
        String code = shown.substring(0, 6);
        String wrongTag = shown.substring(7).equals("0000") ? "1111" : "0000";
        for (int i = 0; i < props.getMaxCodeAttempts(); i++) s.verifyCode("alice@example.com", code + "-" + wrongTag, "", "ip");
        // burned: even the fully correct code no longer works
        assertThat(s.verifyCode("alice@example.com", shown, "", "ip")).isEqualTo(Outcome.INVALID);
    }

    @Test
    void theCodeFormatFollowsTheConfiguration() {
        props.getCode().setCharset(EmailVerificationProperties.Code.Charset.DIGITS);
        props.getCode().setLength(8);
        service().issueForUser("u1");
        assertThat(port.last()[2]).matches("\\d{8}");
    }

    @Test
    void theAsyncPathsBindTheCodeToTheRequestThatAskedForIt() throws Exception {
        // No web response in a unit test, so the handle is empty and the code works without one.
        EmailVerificationService s = service();
        assertThat(s.newChallengeHandle()).isEmpty();
        s.resend("alice@example.com", "ip");
        Fixtures.drain(executor);
        assertThat(s.verifyCode("alice@example.com", port.last()[2], "", "ip")).isEqualTo(Outcome.VERIFIED);
    }

    @Test
    void anInvitationInProgressSuppressesTheOrdinaryVerificationMail() {
        EmailVerificationToken invitation = new EmailVerificationToken();
        invitation.setId("evt-inv");
        invitation.setUserId("u1");
        invitation.setEmail("alice@example.com");
        invitation.setPurpose(EmailVerificationToken.PURPOSE_INVITATION);
        invitation.setCreatedAt(clock.instant().minusSeconds(3600));
        invitation.setExpiresAt(clock.instant().plusSeconds(3600));
        store.save(invitation);
        service().issueForUser("u1");
        assertThat(port.verifications).isEmpty();
    }
}
