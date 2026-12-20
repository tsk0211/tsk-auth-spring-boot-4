package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.security.InMemoryAttemptTracker;
import dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.RateLimiter;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Password-reset requests: 5 per 15 minutes per address, whatever the login lockout is set to. */
class RecoveryRequestLimitTest {

    private static final Duration WINDOW = Duration.ofMinutes(15);

    @Test
    void fiveAreAllowedAndTheSixthIsNot() {
        RecoveryRequestLimit limit = RecoveryRequestLimit.of(new InMemoryRateLimiter(), 5, WINDOW);
        for (int i = 1; i <= 5; i++) assertThat(limit.allow("alice@x.com")).as("request " + i).isTrue();
        assertThat(limit.allow("alice@x.com")).isFalse();
        assertThat(limit.allow(" ALICE@x.com ")).isFalse();                  // same address, other spelling
        assertThat(limit.allow("bob@x.com")).isTrue();                       // other addresses are not affected
    }

    @Test
    void usesTheConfiguredLimitAndWindowAndItsOwnKey() {
        List<String> calls = new ArrayList<>();
        RateLimiter spy = (key, max, window) -> {
            calls.add(key + "|" + max + "|" + window);
            return RateLimiter.Decision.allow();
        };
        RecoveryRequestLimit.of(spy, 5, WINDOW).allow("Alice@X.com");
        assertThat(calls).containsExactly("forgot-password:alice@x.com|5|PT15M");
    }

    @Test
    void badSettingsAreRefused() {
        RateLimiter limiter = new InMemoryRateLimiter();
        assertThatThrownBy(() -> RecoveryRequestLimit.of(limiter, 0, WINDOW)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> RecoveryRequestLimit.of(limiter, 5, Duration.ZERO)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> RecoveryRequestLimit.of(limiter, 5, null)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void withoutARateLimiterItFallsBackToTheAttemptTracker() {
        RecoveryRequestLimit limit = RecoveryRequestLimit.of(new InMemoryAttemptTracker(2, WINDOW));
        assertThat(limit.allow("alice@x.com")).isTrue();
        assertThat(limit.allow("alice@x.com")).isTrue();
        assertThat(limit.allow("alice@x.com")).isFalse();
    }

    @SuppressWarnings("unchecked")
    @Test
    void theSixthRequestSendsNoMailButGetsTheSameAnswer() {
        UserStore users = mock(UserStore.class);
        when(users.findByEmail(any())).thenReturn(Optional.empty());
        ObjectProvider<AuthNotificationPort> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable(any())).thenReturn(mock(AuthNotificationPort.class));
        TskRecoveriesController controller = new TskRecoveriesController(users, mock(CredentialStore.class),
                mock(SessionStore.class), new InMemoryAttemptTracker(100, WINDOW), mock(AuthEventPublisher.class), provider,
                "https://app.example.com", 15);
        controller.setRequestLimit(RecoveryRequestLimit.of(new InMemoryRateLimiter(), 5, WINDOW));
        List<Runnable> queued = new ArrayList<>();
        controller.setExecutor(queued::add);

        Object first = controller.start(new RecoveriesApi.StartRecoveryRequest("alice@x.com"));
        for (int i = 2; i <= 5; i++) controller.start(new RecoveriesApi.StartRecoveryRequest("alice@x.com"));
        Object sixth = controller.start(new RecoveriesApi.StartRecoveryRequest("alice@x.com"));

        assertThat(queued).hasSize(5);                                          // only the first five do any work
        assertThat(String.valueOf(sixth)).isEqualTo(String.valueOf(first));
    }
}
