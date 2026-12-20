package dev.tsk.auth.mailer;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.model.NotificationPreference;
import dev.tsk.auth.core.notify.EmailAlertPolicy;
import dev.tsk.auth.core.notify.EventSeverityPolicy;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.mailer.alert.CompositeAuthEventPublisher;
import dev.tsk.auth.mailer.alert.EventMailDispatcher;
import dev.tsk.email.async.EmailAsyncExecutor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class EventMailDispatcherTest {

    private final Fixtures.MutableClock clock = new Fixtures.MutableClock(Instant.parse("2026-10-02T10:00:00Z"));
    private final Fixtures.RecordingSender sender = new Fixtures.RecordingSender();
    private final Fixtures.MemoryPreferenceStore prefs = new Fixtures.MemoryPreferenceStore();
    private final EmailAsyncExecutor executor = new EmailAsyncExecutor(1, 100);
    private BaseUser alice;
    private UserStore users;

    @BeforeEach
    void setUp() {
        alice = Fixtures.user("u1", "alice@example.com", "Alice", true);
        users = Fixtures.userStore(alice);
    }

    @AfterEach
    void tearDown() {
        executor.close();
    }

    private EventMailDispatcher dispatcher(boolean verificationActive) {
        return new EventMailDispatcher(users, new EmailAlertPolicy(prefs, EventSeverity.MEDIUM), new EventSeverityPolicy(),
                Fixtures.mail(sender, Fixtures.props(), clock), executor, verificationActive, clock);
    }

    private static AuthEvent event(EventType type, Map<String, String> meta) {
        return AuthEvent.of(type, "u1", "local", "203.0.113.7", "Chrome", true, meta);
    }

    private void handle(EventMailDispatcher d, AuthEvent e) throws Exception {
        d.handle(e);
        Fixtures.drain(executor);
    }

    @Test
    void criticalIsAlwaysEmailedEvenWhenTheUserChoseCriticalOnly() throws Exception {
        prefs.save(new NotificationPreference("u1", EventSeverity.CRITICAL, clock.instant()));
        handle(dispatcher(true), event(EventType.PASSWORD_CHANGED, Map.of()));
        assertThat(sender.sent).hasSize(1);
        assertThat(sender.last().subject()).contains("password was changed");
    }

    @Test
    void zeroEventsAreNeverEmailed() throws Exception {
        EventMailDispatcher d = dispatcher(true);
        for (EventType t : new EventType[]{EventType.LOGIN_SUCCESS, EventType.LOGIN_FAILURE, EventType.TOKEN_REFRESH,
                EventType.LOGOUT, EventType.API_KEY_USED, EventType.MFA_SUCCESS}) {
            handle(d, event(t, Map.of()));
        }
        assertThat(sender.sent).isEmpty();
    }

    @Test
    void mediumFollowsTheDefaultLevelAndTheUsersChoice() throws Exception {
        handle(dispatcher(true), event(EventType.PIN_CHANGED, Map.of()));
        assertThat(sender.sent).hasSize(1);          // default level MEDIUM: sent

        sender.sent.clear();
        prefs.save(new NotificationPreference("u1", EventSeverity.CRITICAL, clock.instant()));
        clock.advance(Duration.ofHours(1));
        handle(dispatcher(true), event(EventType.PIN_CHANGED, Map.of()));
        assertThat(sender.sent).isEmpty();           // they asked for critical only
    }

    @Test
    void lowIsEmailedOnlyWhenTheUserAsksForIt() throws Exception {
        handle(dispatcher(true), event(EventType.PROFILE_CHANGED, Map.of()));
        assertThat(sender.sent).isEmpty();
        prefs.save(new NotificationPreference("u1", EventSeverity.LOW, clock.instant()));
        handle(dispatcher(true), event(EventType.PROFILE_CHANGED, Map.of()));
        assertThat(sender.sent).hasSize(1);
    }

    @Test
    void anUnverifiedAddressGetsNothingWhileVerificationIsActive() throws Exception {
        alice.setEmailVerified(false);
        handle(dispatcher(true), event(EventType.PASSWORD_CHANGED, Map.of()));
        assertThat(sender.sent).isEmpty();
        handle(dispatcher(false), event(EventType.PASSWORD_CHANGED, Map.of()));
        assertThat(sender.sent).hasSize(1);          // verification off: nothing to wait for
    }

    @Test
    void repeatedEventsAreMailedOncePerCooldown() throws Exception {
        EventMailDispatcher d = dispatcher(true);
        AuthEvent e = event(EventType.NEW_DEVICE_LOGIN, Fixtures.meta("device", "Chrome"));
        handle(d, e);
        handle(d, e);
        handle(d, e);
        assertThat(sender.sent).hasSize(1);
        clock.advance(Duration.ofMinutes(11));
        handle(d, e);
        assertThat(sender.sent).hasSize(2);
    }

    @Test
    void accountLockedIsMailedAtMostHourly() throws Exception {
        EventMailDispatcher d = dispatcher(true);
        handle(d, event(EventType.ACCOUNT_LOCKED, Map.of()));
        clock.advance(Duration.ofMinutes(30));
        handle(d, event(EventType.ACCOUNT_LOCKED, Map.of()));
        assertThat(sender.sent).hasSize(1);
        clock.advance(Duration.ofMinutes(31));
        handle(d, event(EventType.ACCOUNT_LOCKED, Map.of()));
        assertThat(sender.sent).hasSize(2);
    }

    @Test
    void theWelcomeMailWaitsForVerificationWhenItIsActive() throws Exception {
        EventMailDispatcher d = dispatcher(true);
        alice.setEmailVerified(false);
        handle(d, event(EventType.USER_CREATED, Map.of()));
        assertThat(sender.sent).isEmpty();           // sign-up alone sends nothing

        alice.setEmailVerified(true);
        handle(d, event(EventType.EMAIL_VERIFIED, Map.of("purpose", "EMAIL_VERIFICATION")));
        assertThat(sender.sent).hasSize(1);
        assertThat(sender.last().subject()).isEqualTo("Welcome to My App");
    }

    @Test
    void aSocialSignUpIsWelcomedAtOnceBecauseTheProviderAlreadyVouchedForTheAddress() throws Exception {
        alice.setEmailVerified(true);
        handle(dispatcher(true), event(EventType.USER_CREATED, Map.of()));
        assertThat(sender.sent).hasSize(1);
        assertThat(sender.last().subject()).isEqualTo("Welcome to My App");
    }

    @Test
    void theSignUpEventDoesNotUseUpTheWelcomeThatFollowsVerification() throws Exception {
        EventMailDispatcher d = dispatcher(true);
        alice.setEmailVerified(false);
        handle(d, event(EventType.USER_CREATED, Map.of()));
        alice.setEmailVerified(true);
        handle(d, event(EventType.EMAIL_VERIFIED, Map.of("purpose", "EMAIL_VERIFICATION")));
        assertThat(sender.sent).hasSize(1);
    }

    @Test
    void anAcceptedInvitationIsWelcomedToo() throws Exception {
        handle(dispatcher(true), event(EventType.EMAIL_VERIFIED, Map.of("purpose", "INVITATION")));
        assertThat(sender.sent).hasSize(1);
        assertThat(sender.last().subject()).isEqualTo("Welcome to My App");
    }

    @Test
    void reverifyingAfterAnEmailChangeSendsNoWelcome() throws Exception {
        handle(dispatcher(true), event(EventType.EMAIL_VERIFIED, Map.of("purpose", "EMAIL_CHANGE")));
        assertThat(sender.sent).isEmpty();
    }

    @Test
    void withoutVerificationTheWelcomeGoesOutAtSignUp() throws Exception {
        alice.setEmailVerified(false);
        handle(dispatcher(false), event(EventType.USER_CREATED, Map.of()));
        assertThat(sender.sent).hasSize(1);
        assertThat(sender.last().subject()).isEqualTo("Welcome to My App");
    }

    @Test
    void theWelcomeRespectsTheUsersLevelBecauseItIsMedium() throws Exception {
        prefs.save(new NotificationPreference("u1", EventSeverity.CRITICAL, clock.instant()));
        handle(dispatcher(true), event(EventType.EMAIL_VERIFIED, Map.of("purpose", "EMAIL_VERIFICATION")));
        assertThat(sender.sent).isEmpty();
    }

    @Test
    void verificationBookkeepingEventsAreNotMailed() throws Exception {
        EventMailDispatcher d = dispatcher(true);
        handle(d, event(EventType.VERIFICATION_SUCCESS, Map.of()));
        handle(d, event(EventType.VERIFICATION_FAILED, Map.of()));
        handle(d, event(EventType.EMAIL_TEMPLATE_UPDATED, Map.of()));
        assertThat(sender.sent).isEmpty();
    }

    @Test
    void unknownUsersMissingEmailsAndNullsAreIgnored() throws Exception {
        EventMailDispatcher d = dispatcher(true);
        handle(d, AuthEvent.of(EventType.PASSWORD_CHANGED, "ghost", "local", null, null, true));
        handle(d, AuthEvent.of(EventType.PASSWORD_CHANGED, null, "local", null, null, true));
        d.handle(null);
        alice.setEmail(" ");
        handle(d, event(EventType.PASSWORD_CHANGED, Map.of()));
        assertThat(sender.sent).isEmpty();
    }

    @Test
    void aFailingSenderNeverBreaksTheCaller() throws Exception {
        sender.fail = true;
        handle(dispatcher(true), event(EventType.PASSWORD_CHANGED, Map.of()));
        assertThat(sender.sent).isEmpty();
    }

    @Test
    void theCompositePublisherAlwaysRunsTheOriginalAndNeverFailsBecauseOfMail() throws Exception {
        List<AuthEvent> seen = new ArrayList<>();
        EventMailDispatcher d = dispatcher(true);
        CompositeAuthEventPublisher composite = new CompositeAuthEventPublisher(seen::add, () -> d);
        composite.publish(event(EventType.PASSWORD_CHANGED, Map.of()));
        Fixtures.drain(executor);
        assertThat(seen).hasSize(1);
        assertThat(sender.sent).hasSize(1);

        CompositeAuthEventPublisher broken = new CompositeAuthEventPublisher(seen::add, () -> { throw new IllegalStateException("no dispatcher"); });
        broken.publish(event(EventType.PASSWORD_CHANGED, Map.of()));
        assertThat(seen).hasSize(2);
    }
}
