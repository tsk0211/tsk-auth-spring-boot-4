package dev.tsk.auth.core.model;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The decisions the models make on their own data: expiry, validity, rotation, limits and display text. */
class ModelBehaviourTest {

    private static final Instant PAST = Instant.now().minus(Duration.ofHours(1));
    private static final Instant FUTURE = Instant.now().plus(Duration.ofHours(1));

    @Test
    void aSessionIsInvalidOnceRevokedOrExpired() {
        AuthSessionModel s = new AuthSessionModel();
        assertThat(s.isExpired()).isFalse();
        s.setExpiresAt(FUTURE);
        assertThat(s.isInvalid()).isFalse();
        s.setRevoked(true);
        assertThat(s.isInvalid()).isTrue();
        s.setRevoked(false);
        s.setExpiresAt(PAST);
        assertThat(s.isExpired()).isTrue();
        assertThat(s.isInvalid()).isTrue();
    }

    @Test
    void aSessionRotatesWhenLittleOfItsLifeIsLeft() {
        AuthSessionModel s = new AuthSessionModel();
        assertThat(s.shouldRotate(20)).as("no dates").isFalse();

        Instant now = Instant.now();
        s.setCreatedAt(now.minus(Duration.ofHours(9)));
        s.setExpiresAt(now.plus(Duration.ofHours(1)));
        assertThat(s.shouldRotate(20)).as("10% left").isTrue();
        assertThat(s.shouldRotate(5)).isFalse();

        s.setExpiresAt(now.minusSeconds(1));
        assertThat(s.shouldRotate(0)).as("already over").isTrue();

        s.setCreatedAt(now.plus(Duration.ofHours(2)));
        s.setExpiresAt(now.plus(Duration.ofHours(1)));
        assertThat(s.shouldRotate(0)).as("zero or negative lifetime").isTrue();
    }

    @Test
    void stateTokensAndKeysExpireAndApiKeysStopWhenRevoked() {
        AuthState state = new AuthState();
        assertThat(state.isExpired()).isFalse();
        state.setExpiresAt(PAST);
        assertThat(state.isExpired()).isTrue();
        state.putMeta("step", "mfa");
        assertThat(state.getMeta("step")).isEqualTo("mfa");

        EmailVerificationToken token = new EmailVerificationToken();
        assertThat(token.isConsumed()).isFalse();
        token.setConsumedAt(PAST);
        assertThat(token.isConsumed()).isTrue();

        ApiKey key = new ApiKey();
        assertThat(key.isValid()).isTrue();
        key.setExpiresAt(PAST);
        assertThat(key.isExpired()).isTrue();
        assertThat(key.isValid()).isFalse();
        key.setExpiresAt(FUTURE);
        key.setRevoked(true);
        assertThat(key.isValid()).isFalse();
    }

    @Test
    void aUserIsActiveOnlyWhenActiveAndNotDeleted() {
        BaseUser user = new BaseUser();
        user.setStatus("active");
        assertThat(user.isActive()).isTrue();
        user.setDeleted(true);
        assertThat(user.isActive()).isFalse();
        user.setStatus("SUSPENDED");
        user.setDeleted(false);
        assertThat(user.isActive()).isFalse();

        assertThat(user.hasPhoneNumber()).isFalse();
        user.setPhoneNumber(" ");
        assertThat(user.hasPhoneNumber()).isFalse();
        user.setPhoneNumber("+911234567890");
        assertThat(user.hasPhoneNumber()).isTrue();
        assertThat(user.getRoles()).isEmpty();
        assertThat(user.getEffectivePermissions()).isEqualTo(user.getPermissions()).isEmpty();
    }

    @Test
    void credentialsKnowWhatTheyHoldAndAResetTokenIsSingleUse() {
        UserCredential c = new UserCredential("u1");
        assertThat(c.getUserId()).isEqualTo("u1");
        assertThat(c.hasPassword()).isFalse();
        assertThat(c.hasPin()).isFalse();
        assertThat(c.hasTotp()).isFalse();
        c.setPasswordHash(" ");
        c.setPinHash("");
        c.setTotpSecret(" ");
        assertThat(c.hasPassword() || c.hasPin() || c.hasTotp()).isFalse();
        c.setPasswordHash("$2a$hash");
        c.setPinHash("pin");
        c.setTotpSecret("SECRET");
        assertThat(c.hasPassword() && c.hasPin() && c.hasTotp()).isTrue();

        c.setResetTokenHash("h");
        c.setResetTokenExpiresAt(FUTURE);
        assertThat(c.hasActiveResetToken()).isTrue();
        c.setResetTokenUsed(true);
        assertThat(c.hasActiveResetToken()).isFalse();
        c.setResetTokenHash(" ");
        c.setResetTokenUsed(false);
        assertThat(c.hasActiveResetToken()).isFalse();

        c.setResetTokenHash("h");
        c.clearResetToken();
        assertThat(c.getResetTokenHash()).isNull();
        assertThat(c.getResetTokenExpiresAt()).isNull();
        assertThat(c.isResetTokenUsed()).isFalse();
    }

    @Test
    void aLocationIsShownAsPreciselyAsItIsKnown() {
        GeoLocation g = new GeoLocation();
        assertThat(g.toDisplayString()).isEqualTo("Unknown location");
        g.setIp("203.0.113.9");
        assertThat(g.toDisplayString()).isEqualTo("203.0.113.9");
        g.setCity("Pune");
        assertThat(g.toDisplayString()).as("city without country").isEqualTo("203.0.113.9");
        g.setCountryName("India");
        assertThat(g.toDisplayString()).isEqualTo("Pune, India");
        g.setCity(null);
        assertThat(g.toDisplayString()).isEqualTo("India");
    }

    @Test
    void planLimitsAndFeatures() {
        SubscriptionPlan plan = new SubscriptionPlan();
        assertThat(plan.hasFeature("api_keys")).isFalse();
        plan.setFeatures(List.of("api_keys"));
        assertThat(plan.hasFeature("api_keys")).isTrue();
        assertThat(plan.isSessionLimitReached(100)).as("0 = unlimited").isFalse();
        plan.setMaxSessions(2);
        assertThat(plan.isSessionLimitReached(1)).isFalse();
        assertThat(plan.isSessionLimitReached(2)).isTrue();
    }

    @Test
    void loginIsAllowedForRunningSubscriptionsOrWhenNotEnforced() {
        SubscriptionInfo info = new SubscriptionInfo("u1", "pro", SubscriptionInfo.Status.EXPIRED, null);
        assertThat(info.isLoginAllowed()).isFalse();
        info.setEnforced(false);
        assertThat(info.isLoginAllowed()).isTrue();
        info.setEnforced(true);
        for (SubscriptionInfo.Status ok : List.of(SubscriptionInfo.Status.ACTIVE, SubscriptionInfo.Status.TRIAL,
                SubscriptionInfo.Status.PAST_DUE, SubscriptionInfo.Status.NONE)) {
            info.setStatus(ok);
            assertThat(info.isLoginAllowed()).as(ok.name()).isTrue();
        }
        info.setStatus(null);
        assertThat(info.isLoginAllowed()).isTrue();

        info.setStatus(SubscriptionInfo.Status.SUSPENDED);
        assertThat(info.isSuspended()).isTrue();
        info.setEnforced(false);
        assertThat(info.isSuspended()).isFalse();
        assertThat(SubscriptionInfo.freeTier("u2").getPlanId()).isEqualTo("free");
    }

    @Test
    void stepResultsSayWhatComesNext() {
        assertThat(AuthStepResult.complete("u1")).satisfies(r -> {
            assertThat(r.isComplete()).isTrue();
            assertThat(r.getUserId()).isEqualTo("u1");
        });
        AuthStepResult mfa = AuthStepResult.mfaRequired("u1", "S1", "TOTP");
        assertThat(mfa.isMfaRequired()).isTrue();
        assertThat(mfa.getStateId()).isEqualTo("S1");
        assertThat(mfa.getMfaType()).isEqualTo("TOTP");
        assertThat(mfa.getDetails()).isEmpty();
        assertThat(AuthStepResult.mfaRequired("u1", "S1", "EMAIL", Map.of("factors", List.of())).getDetails()).containsKey("factors");
        assertThat(AuthStepResult.mfaRequired("u1", "S1", "EMAIL", null).getDetails()).isEmpty();
        assertThat(AuthStepResult.pending("S2", "check your mail")).satisfies(r -> {
            assertThat(r.isPending()).isTrue();
            assertThat(r.getMessage()).isEqualTo("check your mail");
        });
        assertThat(AuthStepResult.gone().isGone()).isTrue();
        AuthStepResult failed = AuthStepResult.failed("bad password");
        assertThat(failed.isFailed()).isTrue();
        assertThat(failed.getStatus()).isEqualTo(AuthStepResult.Status.FAILED);
        assertThat(failed.isComplete() || failed.isPending() || failed.isGone() || failed.isMfaRequired()).isFalse();
    }

    @Test
    void pagesCountUp() {
        assertThat(new PageResult<>(List.of(), 0, 10, 25).totalPages()).isEqualTo(3);
        assertThat(new PageResult<>(List.of(), 0, 0, 25).totalPages()).isZero();
    }

    @Test
    void plansPricesAndSubscriptionsCheckWhatTheyAreGiven() {
        assertThatThrownBy(() -> new PlanPrice("rupees", 100, BillingInterval.MONTH, 1)).hasMessageContaining("ISO 4217");
        assertThatThrownBy(() -> new PlanPrice(null, 100, BillingInterval.MONTH, 1)).hasMessageContaining("ISO 4217");
        assertThatThrownBy(() -> new PlanPrice("INR", 0, BillingInterval.MONTH, 1)).hasMessageContaining("positive");
        assertThatThrownBy(() -> new PlanPrice("INR", 1, null, 1)).hasMessageContaining("interval is required");
        assertThatThrownBy(() -> new PlanPrice("INR", 1, BillingInterval.DAY, 0)).hasMessageContaining("intervalCount");
        PlanPrice oneTime = new PlanPrice("inr", 1, BillingInterval.ONE_TIME, 9);
        assertThat(oneTime.intervalCount()).isEqualTo(1);
        assertThat(oneTime.currency()).isEqualTo("INR");
        assertThat(oneTime.isIn("inr")).isTrue();
        assertThat(oneTime.isIn(null)).isFalse();

        SubscriptionPlan limits = new SubscriptionPlan();
        assertThatThrownBy(() -> new PlanVersion(" ", 1, limits, null, null, null)).hasMessage("code is required");
        assertThatThrownBy(() -> new PlanVersion(null, 1, limits, null, null, null)).hasMessage("code is required");
        assertThatThrownBy(() -> new PlanVersion("p", 0, limits, null, null, null)).hasMessage("version must be positive");
        assertThatThrownBy(() -> new PlanVersion("p", 1, null, null, null, null)).hasMessage("limits are required");
        PlanVersion v = new PlanVersion("p", 1, limits, List.of(oneTime), null, null);
        assertThat(v.price("INR")).contains(oneTime);
        assertThat(v.price("USD")).isEmpty();
        assertThat(v.isFree()).isFalse();

        PlanRecord rec = new PlanRecord("p", PlanStatus.DRAFT, 1, PAST);
        assertThat(rec.withStatus(PlanStatus.ACTIVE, FUTURE)).isEqualTo(new PlanRecord("p", PlanStatus.ACTIVE, 1, FUTURE));
        assertThat(rec.withCurrentVersion(2, FUTURE).currentVersion()).isEqualTo(2);

        assertThatThrownBy(() -> new SubscriptionRecord(" ", "p", 1, SubscriptionInfo.Status.ACTIVE, null, null, null, false,
                null, null, null, 0, null, null, null, false)).hasMessage("userId is required");
        assertThatThrownBy(() -> new SubscriptionRecord(null, "p", 1, SubscriptionInfo.Status.ACTIVE, null, null, null, false,
                null, null, null, 0, null, null, null, false)).hasMessage("userId is required");
        assertThatThrownBy(() -> new SubscriptionRecord("u", "p", 1, null, null, null, null, false,
                null, null, null, 0, null, null, null, false)).hasMessage("status is required");

        assertThatThrownBy(() -> SubscriptionChange.forUser(" ").build()).hasMessage("userId is required");
        assertThatThrownBy(() -> SubscriptionChange.forUser(null).build()).hasMessage("userId is required");
        SubscriptionChange change = SubscriptionChange.forUser("u").plan("p").status(SubscriptionInfo.Status.TRIAL)
                .periodEnd(FUTURE).cancelAtPeriodEnd(true).provider("stripe", "sub").eventAt(PAST).renewal(true)
                .source(" ").actor("a").reason("r").build();
        assertThat(change.source()).isEqualTo("application");
        assertThat(change.periodEnd()).isEqualTo(FUTURE);
        assertThat(change.renewal()).isTrue();
        assertThat(SubscriptionChange.forUser("u").periodEnd(FUTURE).noPeriodEnd().build()).satisfies(c -> {
            assertThat(c.periodEnd()).isNull();
            assertThat(c.clearPeriodEnd()).isTrue();
        });
    }
}
