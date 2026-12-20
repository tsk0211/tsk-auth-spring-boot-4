package dev.tsk.auth.subscription.enforce;

import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.model.SubscriptionRecord;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskEnforcementPolicyTest {

    private static final Instant END = Instant.parse("2026-12-10T00:00:00Z");
    private final TskEnforcementPolicy policy = new TskEnforcementPolicy(Duration.ofDays(7), "free");

    private static SubscriptionRecord rec(Status status, Instant end, Instant graceUntil, boolean cancelAtEnd) {
        return new SubscriptionRecord("u1", "pro", 3, status, END.minusSeconds(86_400), end, graceUntil, cancelAtEnd,
                null, null, null, 1, END, null, null, false);
    }

    @Test
    void aRunningPeriodIsActiveAndCarriesItsPlanVersion() {
        SubscriptionInfo info = policy.evaluate("u1", rec(Status.ACTIVE, END, null, false), EnforcementMode.ENFORCE,
                END.minusSeconds(1));

        assertThat(info.getStatus()).isEqualTo(Status.ACTIVE);
        assertThat(info.getPlanId()).isEqualTo("pro");
        assertThat(info.getPlanVersion()).isEqualTo(3);
        assertThat(info.getExpiresAt()).isEqualTo(END);
        assertThat(info.isEnforced()).isTrue();
        assertThat(info.isLoginAllowed()).isTrue();
        assertThat(info.getWarning()).isNull();
    }

    @Test
    void anEndedPeriodIsPastDueDuringTheGracePeriodThenExpired() {
        SubscriptionInfo inGrace = policy.evaluate("u1", rec(Status.ACTIVE, END, null, false), EnforcementMode.ENFORCE,
                END.plus(Duration.ofDays(3)));
        assertThat(inGrace.getStatus()).isEqualTo(Status.PAST_DUE);
        assertThat(inGrace.getGraceUntil()).isEqualTo(END.plus(Duration.ofDays(7)));
        assertThat(inGrace.getWarning()).isEqualTo("PAST_DUE");
        assertThat(inGrace.isLoginAllowed()).isTrue();

        SubscriptionInfo after = policy.evaluate("u1", rec(Status.ACTIVE, END, null, false), EnforcementMode.ENFORCE,
                END.plus(Duration.ofDays(7)));
        assertThat(after.getStatus()).isEqualTo(Status.EXPIRED);
        assertThat(after.getWarning()).isEqualTo("EXPIRED");
        assertThat(after.isLoginAllowed()).isFalse();
    }

    @Test
    void aStoredGraceDateWinsOverTheConfiguredPeriod() {
        Instant until = END.plus(Duration.ofDays(1));

        SubscriptionInfo info = policy.evaluate("u1", rec(Status.PAST_DUE, END, until, false), EnforcementMode.ENFORCE,
                END.plus(Duration.ofHours(30)));

        assertThat(info.getStatus()).isEqualTo(Status.EXPIRED);
    }

    @Test
    void aSubscriptionCancelledAtPeriodEndGetsNoGrace() {
        SubscriptionInfo info = policy.evaluate("u1", rec(Status.TRIAL, END, null, true), EnforcementMode.ENFORCE, END);

        assertThat(info.getStatus()).isEqualTo(Status.CANCELLED);
        assertThat(info.isLoginAllowed()).isFalse();
    }

    @Test
    void stoppedOrOpenEndedSubscriptionsKeepTheirStatus() {
        assertThat(policy.evaluate("u1", rec(Status.SUSPENDED, END, null, false), EnforcementMode.ENFORCE, END.plusSeconds(9))
                .getStatus()).isEqualTo(Status.SUSPENDED);
        assertThat(policy.evaluate("u1", rec(Status.ACTIVE, null, null, false), EnforcementMode.ENFORCE, END.plusSeconds(9))
                .getStatus()).isEqualTo(Status.ACTIVE);
    }

    @Test
    void warnModeNamesTheProblemButRefusesNothing() {
        SubscriptionInfo info = policy.evaluate("u1", rec(Status.SUSPENDED, END, null, false), EnforcementMode.WARN, END);

        assertThat(info.isEnforced()).isFalse();
        assertThat(info.isLoginAllowed()).isTrue();
        assertThat(info.getWarning()).isEqualTo("SUSPENDED");
    }

    @Test
    void offModeRefusesNothingAndWarnsAboutNothing() {
        SubscriptionInfo info = policy.evaluate("u1", rec(Status.ACTIVE, END, null, false), null, END.plus(Duration.ofDays(2)));

        assertThat(info.isEnforced()).isFalse();
        assertThat(info.getWarning()).isNull();
        assertThat(info.getStatus()).isEqualTo(Status.PAST_DUE);
    }

    @Test
    void aUserWithoutSubscriptionIsOnTheFreePlan() {
        SubscriptionInfo info = policy.evaluate("u1", null, EnforcementMode.ENFORCE, END);
        assertThat(info.getPlanId()).isEqualTo("free");
        assertThat(info.getStatus()).isEqualTo(Status.ACTIVE);
        assertThat(info.isLoginAllowed()).isTrue();
        assertThat(info.getWarning()).isNull();

        assertThat(new TskEnforcementPolicy(Duration.ofDays(-1), "free").evaluate("u1", rec(Status.ACTIVE, END, null, false),
                EnforcementMode.ENFORCE, END).getStatus()).as("a negative grace is no grace").isEqualTo(Status.EXPIRED);
    }

    @Test
    void theFreePlanIsRequired() {
        assertThatThrownBy(() -> new TskEnforcementPolicy(null, " ")).hasMessageContaining("free-plan is required");
        assertThatThrownBy(() -> new TskEnforcementPolicy(null, null)).isInstanceOf(IllegalStateException.class);
    }
}
