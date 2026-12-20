package dev.tsk.auth.mailer;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.EmailVerificationToken;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;




import dev.tsk.auth.mailer.invitation.TskInvitationController;
import dev.tsk.auth.mailer.invitation.InvitationService;
import dev.tsk.auth.mailer.invitation.InvitationService.AcceptOutcome;
import dev.tsk.auth.mailer.invitation.InvitationService.InviteException;
import dev.tsk.auth.mailer.invitation.InvitationService.InviteProblem;
import dev.tsk.auth.mailer.support.Tokens;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class InvitationServiceTest {

    private final Fixtures.MutableClock clock = new Fixtures.MutableClock(Instant.parse("2026-10-03T10:00:00Z"));
    private final Fixtures.MemoryVerificationStore store = new Fixtures.MemoryVerificationStore();
    private final Fixtures.RecordingSender sender = new Fixtures.RecordingSender();
    private final Map<String, BaseUser> users = new HashMap<>();
    private final List<UserCredential> credentials = new ArrayList<>();
    private final List<AuthEvent> events = new ArrayList<>();
    private final List<String> hookSawInvitation = new ArrayList<>();
    private final EmailVerificationProperties verification = Fixtures.verificationProps();
    private final MailerProperties mailer = Fixtures.props();
    private InvitationService service;

    @BeforeEach
    void setUp() {
        UserStore userStore = mock(UserStore.class);
        when(userStore.create(any(BaseUser.class))).thenAnswer(i -> { BaseUser u = i.getArgument(0); users.put(u.getId(), u); return u; });
        when(userStore.findById(anyString())).thenAnswer(i -> Optional.ofNullable(users.get((String) i.getArgument(0))));
        when(userStore.existsByEmail(anyString())).thenAnswer(i -> users.values().stream().anyMatch(u -> i.getArgument(0).equals(u.getEmail())));
        CredentialStore credentialStore = mock(CredentialStore.class);
        when(credentialStore.save(any(UserCredential.class))).thenAnswer(i -> { credentials.add(i.getArgument(0)); return i.getArgument(0); });
        int[] ids = {0};
        AuthMailService mail = Fixtures.mail(sender, mailer, clock);
        service = new InvitationService(userStore, credentialStore, new dev.tsk.auth.core.user.UserType(dev.tsk.auth.core.model.BaseUser.class), new dev.tsk.auth.core.id.IdAssigner(spec -> "u-" + (++ids[0])), store,
                u -> hookSawInvitation.add(store.findActiveByUserId(u.getId()).map(EmailVerificationToken::getPurpose).orElse("none")),
                events::add, mail, verification, mailer, "code-key-code-key-code-key-1234".getBytes(), clock);
    }

    private String emailedCode() {
        Matcher m = Pattern.compile("\\n([2-9BCDFGHJKMNPQRSTVWXZ]{6})\\n").matcher(sender.last().text());
        assertThat(m.find()).as(sender.last().text()).isTrue();
        return m.group(1);
    }

    private static String tokenOf(String link) {
        return link.substring(link.indexOf("token=") + 6);
    }

    @Test
    void invitingCreatesAnUnverifiedAccountWithNoPasswordAndEmailsOnlyTheCode() {
        var created = service.invite("New.Person@Example.com", " Nia ", "owner");

        BaseUser user = users.get(created.userId());
        assertThat(user.getEmail()).isEqualTo("new.person@example.com");   // lower-cased like registration
        assertThat(user.getName()).isEqualTo("Nia");
        assertThat(user.isEmailVerified()).isFalse();
        assertThat(user.isActive()).isTrue();
        assertThat(credentials).isEmpty();                                   // no password: nobody can sign in yet

        assertThat(created.link()).startsWith("https://app.test/auth/accept-invitation?token=");
        assertThat(created.expiresAt()).isEqualTo(clock.instant().plus(Duration.ofHours(72)));
        assertThat(created.codeEmailed()).isTrue();

        // The email carries the code, never the link.
        assertThat(sender.sent).hasSize(1);
        assertThat(sender.last().primaryRecipient()).isEqualTo("new.person@example.com");
        assertThat(sender.last().subject()).isEqualTo("You've been invited to My App");
        assertThat(sender.last().text()).doesNotContain(tokenOf(created.link())).doesNotContain("accept-invitation");
        assertThat(emailedCode()).hasSize(6);
        assertThat(sender.last().text()).contains("3 days");

        assertThat(events).extracting(AuthEvent::type).containsExactly(EventType.USER_CREATED);
        assertThat(events.get(0).metadata()).containsEntry("invitedBy", "owner");
    }

    @Test
    void onlyHashesAreStoredAndTheInvitationExistsBeforeTheHookRuns() {
        var created = service.invite("p@example.com", null, "owner");
        EmailVerificationToken stored = store.findActiveByUserId(created.userId()).orElseThrow();
        assertThat(stored.getPurpose()).isEqualTo(EmailVerificationToken.PURPOSE_INVITATION);
        assertThat(stored.getTokenHash()).isEqualTo(Tokens.sha256Hex(tokenOf(created.link())));
        assertThat(stored.getCodeHash()).hasSize(64).isNotEqualTo(emailedCode());
        // The verification trigger wraps the hook: it must find the invitation and send no competing email.
        assertThat(hookSawInvitation).containsExactly(EmailVerificationToken.PURPOSE_INVITATION);
    }

    @Test
    void refusesBadOrTakenAddresses() {
        service.invite("taken@example.com", null, "owner");
        assertThatThrownBy(() -> service.invite("TAKEN@example.com", null, "owner"))
                .isInstanceOf(InviteException.class).extracting("problem").isEqualTo(InviteProblem.EMAIL_TAKEN);
        assertThatThrownBy(() -> service.invite("not an address", null, "owner"))
                .isInstanceOf(InviteException.class).extracting("problem").isEqualTo(InviteProblem.INVALID_EMAIL);
        assertThatThrownBy(() -> service.invite(null, null, "owner")).isInstanceOf(InviteException.class);
    }

    @Test
    void aFailedCodeEmailStillCreatesTheInvitationAndSaysSo() {
        sender.fail = true;
        var created = service.invite("p@example.com", null, "owner");
        assertThat(created.codeEmailed()).isFalse();
        assertThat(users).containsKey(created.userId());
    }

    @Test
    void acceptingNeedsTheLinkTheCodeAndANewPasswordAndProvesTheMailbox() {
        var created = service.invite("p@example.com", "Pat", "owner");
        String code = emailedCode();
        events.clear();

        assertThat(service.accept(tokenOf(created.link()), code, "correct horse battery", "9.9.9.9")).isEqualTo(AcceptOutcome.ACCEPTED);

        BaseUser user = users.get(created.userId());
        assertThat(user.isEmailVerified()).isTrue();
        assertThat(credentials).hasSize(1);
        assertThat(new BCryptPasswordEncoder().matches("correct horse battery", credentials.get(0).getPasswordHash())).isTrue();
        assertThat(events).extracting(AuthEvent::type).containsExactly(EventType.EMAIL_VERIFIED, EventType.VERIFICATION_SUCCESS);
        assertThat(events.get(0).metadata()).containsEntry("purpose", "INVITATION");   // so the welcome mail follows

        // single use
        assertThat(service.accept(tokenOf(created.link()), code, "another password", "9.9.9.9")).isEqualTo(AcceptOutcome.INVALID);
    }

    @Test
    void aTypedCodeIsReadLeniently() {
        var created = service.invite("p@example.com", null, "owner");
        String typed = " " + emailedCode().toLowerCase() + " ";
        assertThat(service.accept(tokenOf(created.link()), typed, "correct horse battery", "ip")).isEqualTo(AcceptOutcome.ACCEPTED);
    }

    @Test
    void theLinkAloneOrTheCodeAloneGetsNobodyIn() {
        var created = service.invite("p@example.com", null, "owner");
        String code = emailedCode();
        assertThat(service.accept(tokenOf(created.link()), null, "correct horse battery", "ip")).isEqualTo(AcceptOutcome.INVALID);
        assertThat(service.accept(tokenOf(created.link()), "", "correct horse battery", "ip")).isEqualTo(AcceptOutcome.INVALID);
        assertThat(service.accept(tokenOf(created.link()), "WRONG1", "correct horse battery", "ip")).isEqualTo(AcceptOutcome.INVALID);
        assertThat(service.accept("not-the-token", code, "correct horse battery", "ip")).isEqualTo(AcceptOutcome.INVALID);
        assertThat(service.accept(null, code, "correct horse battery", "ip")).isEqualTo(AcceptOutcome.INVALID);
        assertThat(users.get(created.userId()).isEmailVerified()).isFalse();
        assertThat(credentials).isEmpty();
    }

    @Test
    void anotherPersonsCodeDoesNotWorkOnThisInvitation() {
        var first = service.invite("a@example.com", null, "owner");
        String firstCode = emailedCode();
        var second = service.invite("b@example.com", null, "owner");
        assertThat(service.accept(tokenOf(second.link()), firstCode, "correct horse battery", "ip")).isEqualTo(AcceptOutcome.INVALID);
        assertThat(service.accept(tokenOf(first.link()), firstCode, "correct horse battery", "ip")).isEqualTo(AcceptOutcome.ACCEPTED);
    }

    @Test
    void theCodeIsBurnedAfterTooManyWrongGuesses() {
        var created = service.invite("p@example.com", null, "owner");
        String code = emailedCode();
        for (int i = 0; i < verification.getMaxCodeAttempts(); i++) {
            service.accept(tokenOf(created.link()), "WRONG1", "correct horse battery", "ip");
        }
        service.accept(tokenOf(created.link()), "WRONG1", "correct horse battery", "ip");   // the one that burns it
        assertThat(service.accept(tokenOf(created.link()), code, "correct horse battery", "ip")).isEqualTo(AcceptOutcome.INVALID);
        assertThat(users.get(created.userId()).isEmailVerified()).isFalse();
    }

    @Test
    void anExpiredInvitationSaysSo() {
        var created = service.invite("p@example.com", null, "owner");
        String code = emailedCode();
        clock.advance(Duration.ofHours(73));
        assertThat(service.accept(tokenOf(created.link()), code, "correct horse battery", "ip")).isEqualTo(AcceptOutcome.EXPIRED);
        assertThat(users.get(created.userId()).isEmailVerified()).isFalse();
    }

    @Test
    void aWeakPasswordIsRefusedWithoutSpendingTheInvitation() {
        var created = service.invite("p@example.com", null, "owner");
        String code = emailedCode();
        assertThat(service.accept(tokenOf(created.link()), code, "short", "ip")).isEqualTo(AcceptOutcome.WEAK_PASSWORD);
        assertThat(service.accept(tokenOf(created.link()), code, null, "ip")).isEqualTo(AcceptOutcome.WEAK_PASSWORD);
        assertThat(service.accept(tokenOf(created.link()), code, "x".repeat(73), "ip")).isEqualTo(AcceptOutcome.WEAK_PASSWORD);
        assertThat(service.accept(tokenOf(created.link()), code, "\u00e9".repeat(37), "ip")).isEqualTo(AcceptOutcome.WEAK_PASSWORD);   // 74 bytes
        assertThat(service.accept(tokenOf(created.link()), code, "x".repeat(72), "ip")).isEqualTo(AcceptOutcome.ACCEPTED);
    }

    @Test
    void theApplicationPasswordPolicyIsUsedWithTheInvitedEmail() {
        java.util.List<String> seen = new java.util.ArrayList<>();
        service.setPasswordPolicy((password, identity) -> {
            seen.addAll(identity);
            return password.contains("pat") ? java.util.List.of(new dev.tsk.auth.core.password.PasswordViolation(
                    dev.tsk.auth.core.password.PasswordViolation.CONTAINS_IDENTITY, "no")) : java.util.List.of();
        });
        var created = service.invite("pat@example.com", null, "owner");
        String code = emailedCode();
        assertThat(service.accept(tokenOf(created.link()), code, "pat-is-great-1", "ip")).isEqualTo(AcceptOutcome.WEAK_PASSWORD);
        assertThat(seen).containsExactly("pat@example.com");
        assertThat(service.accept(tokenOf(created.link()), code, "Blue-Kettle-42", "ip")).isEqualTo(AcceptOutcome.ACCEPTED);
    }

    @Test
    void aSuspendedOrChangedAccountCannotAccept() {
        var created = service.invite("p@example.com", null, "owner");
        String code = emailedCode();
        users.get(created.userId()).setStatus("SUSPENDED");
        assertThat(service.accept(tokenOf(created.link()), code, "correct horse battery", "ip")).isEqualTo(AcceptOutcome.INVALID);
    }

    @Test
    void anOrdinaryVerificationTokenCannotBeUsedAsAnInvitation() {
        BaseUser user = Fixtures.user("u9", "v@example.com", "V", false);
        users.put("u9", user);
        EmailVerificationToken t = new EmailVerificationToken();
        t.setId("evt-x");
        t.setUserId("u9");
        t.setEmail("v@example.com");
        t.setPurpose(EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION);
        t.setTokenHash(Tokens.sha256Hex("rawtoken"));
        t.setCodeHash("x");
        t.setCreatedAt(clock.instant());
        t.setExpiresAt(clock.instant().plusSeconds(600));
        store.save(t);
        assertThat(service.accept("rawtoken", "ANYONE", "correct horse battery", "ip")).isEqualTo(AcceptOutcome.INVALID);
        assertThat(credentials).isEmpty();
    }

    @Test
    void invitationsNeedAKey() {
        assertThatThrownBy(() -> new InvitationService(null, null, null, null, store, null, events::add, null, verification, mailer, null, clock))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("master secret");
    }
}
