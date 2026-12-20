package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.security.InMemoryAttemptTracker;
import dev.tsk.auth.core.port.AttemptTracker;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class LockoutDefaultsTest {

    private final AuthLoginProtectionConfiguration config = new AuthLoginProtectionConfiguration();

    @Test
    void theDefaultsAreFiveFailuresForAFifteenMinuteLockoutAndTenForTheAccount() {
        AuthProperties props = new AuthProperties();
        assertThat(props.getSession().getLockoutMaxAttempts()).isEqualTo(5);
        assertThat(props.getSession().getLockoutDuration()).isEqualTo(Duration.ofMinutes(15));
        assertThat(props.getSession().getAccountMaxFailures()).isEqualTo(10);
    }

    @Test
    void theDefaultTrackerLocksOnTheFifthFailureNotTheFourth() {
        AttemptTracker tracker = config.attemptTracker(new AuthProperties());
        for (int i = 0; i < 4; i++) tracker.recordFailure("ip:user");
        assertThat(tracker.isLocked("ip:user")).isFalse();

        tracker.recordFailure("ip:user");

        assertThat(tracker.isLocked("ip:user")).isTrue();
    }

    @Test
    void theLimitFollowsTheProperty() {
        AuthProperties props = new AuthProperties();
        props.getSession().setLockoutMaxAttempts(2);
        AttemptTracker tracker = config.attemptTracker(props);

        tracker.recordFailure("k");
        assertThat(tracker.isLocked("k")).isFalse();
        tracker.recordFailure("k");
        assertThat(tracker.isLocked("k")).isTrue();
    }

    @Test
    void aLimitOfOneLocksOnTheFirstFailure() {
        InMemoryAttemptTracker tracker = new InMemoryAttemptTracker(1, Duration.ofMinutes(5));
        tracker.recordFailure("k");
        assertThat(tracker.isLocked("k")).isTrue();
    }

    @Test
    void refusesALimitBelowOneOrANonPositiveDuration() {
        AuthProperties zero = new AuthProperties();
        zero.getSession().setLockoutMaxAttempts(0);
        assertThatThrownBy(() -> config.attemptTracker(zero)).isInstanceOf(IllegalStateException.class);

        AuthProperties noTime = new AuthProperties();
        noTime.getSession().setLockoutDuration(Duration.ZERO);
        assertThatThrownBy(() -> config.attemptTracker(noTime)).isInstanceOf(IllegalStateException.class);

        assertThatThrownBy(() -> new InMemoryAttemptTracker(0, Duration.ofMinutes(1)))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
