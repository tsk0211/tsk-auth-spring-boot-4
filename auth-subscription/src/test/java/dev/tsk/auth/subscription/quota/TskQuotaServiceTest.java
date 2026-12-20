package dev.tsk.auth.subscription.quota;

import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.model.SubscriptionPlan;
import dev.tsk.auth.subscription.enforce.EnforcementMode;
import dev.tsk.auth.subscription.enforce.EnforcementModeSource;
import dev.tsk.auth.subscription.entitle.Entitlements;
import dev.tsk.auth.subscription.store.JdbcUsageStore;
import dev.tsk.auth.subscription.support.RecordingNotifier;
import dev.tsk.auth.subscription.support.StoreFixture;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;

import static dev.tsk.auth.subscription.support.StoreFixture.NOW;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskQuotaServiceTest {

    private final StoreFixture f = new StoreFixture();
    private final JdbcUsageStore usage = new JdbcUsageStore(f.db.jdbc);
    private final RecordingNotifier notices = new RecordingNotifier();
    private EnforcementMode mode = EnforcementMode.ENFORCE;
    private final EnforcementModeSource modes = new EnforcementModeSource() {
        @Override public EnforcementMode current() { return mode; }
        @Override public void override(EnforcementMode m, String actor) { mode = m; }
        @Override public boolean overridable() { return true; }
    };
    private final Entitlements entitlements = new Entitlements() {
        @Override public Optional<SubscriptionPlan> plan(String userId) {
            SubscriptionPlan p = new SubscriptionPlan();
            p.setQuotas(Map.of("api-calls", 3L, "exports", 0L));
            return Optional.of(p);
        }
        @Override public boolean has(String userId, String feature) { return true; }
        @Override public boolean permits(String userId, String feature) { return true; }
        @Override public long quota(String userId, String key) { return plan(userId).orElseThrow().quota(key); }
    };
    private final TskQuotaService quotas = new TskQuotaService(usage, entitlements, f.subscriptions, modes, notices, f.clock);

    @Test
    void useIsCountedUntilTheLimitAndThenRefusedInEnforceMode() {
        assertThat(quotas.consume("u1", "api-calls", 2).allowed()).isTrue();
        QuotaResult third = quotas.consume("u1", "api-calls", 1);
        assertThat(third.allowed()).isTrue();
        assertThat(third.used()).isEqualTo(3);
        assertThat(third.remaining()).isZero();
        assertThat(notices.sent).containsExactly("limit u1 api-calls 3");

        QuotaResult refused = quotas.consume("u1", "api-calls", 1);
        assertThat(refused.allowed()).isFalse();
        assertThat(refused.used()).as("a refused use is not counted").isEqualTo(3);
        assertThat(notices.sent).as("told once").hasSize(1);
        assertThat(quotas.check("u1", "api-calls").allowed()).isFalse();
    }

    @Test
    void aUseThatWouldPassTheLimitIsRefusedAndTold() {
        quotas.consume("u1", "api-calls", 2);

        assertThat(quotas.consume("u1", "api-calls", 5).allowed()).isFalse();
        assertThat(notices.sent).containsExactly("limit u1 api-calls 3");
    }

    @Test
    void warnAndOffModesCountPastTheLimit() {
        mode = EnforcementMode.WARN;
        QuotaResult over = quotas.consume("u1", "api-calls", 5);
        assertThat(over.allowed()).isTrue();
        assertThat(over.used()).isEqualTo(5);
        assertThat(over.remaining()).isZero();
        mode = EnforcementMode.OFF;
        assertThat(quotas.consume("u1", "api-calls", 1).used()).isEqualTo(6);
        assertThat(quotas.check("u1", "api-calls").allowed()).isTrue();
        assertThat(notices.sent).containsExactly("limit u1 api-calls 3");
    }

    @Test
    void anUnlimitedQuotaIsCountedButNeverRefused() {
        QuotaResult r = quotas.consume("u1", "exports", 1_000);
        assertThat(r.allowed()).isTrue();
        assertThat(r.unlimited()).isTrue();
        assertThat(r.remaining()).isEqualTo(Long.MAX_VALUE);
        assertThat(quotas.check("u1", "unknown").unlimited()).isTrue();
        assertThatThrownBy(() -> quotas.consume("u1", "exports", 0)).hasMessage("amount must be positive");
    }

    @Test
    void usageListsEveryQuotaOfThePlan() {
        quotas.consume("u1", "api-calls", 1);

        assertThat(quotas.usage("u1")).containsOnlyKeys("api-calls", "exports");
        assertThat(quotas.usage("u1").get("api-calls").used()).isEqualTo(1);
    }

    @Test
    void thePeriodIsThePaidPeriodOrTheCalendarMonth() {
        Instant monthStart = Instant.parse("2026-12-01T00:00:00Z");
        assertThat(quotas.periodStart("u1")).isEqualTo(monthStart);

        f.updater(null).apply(SubscriptionChange.forUser("u1").plan("pro").status(Status.ACTIVE)
                .periodEnd(NOW.plus(Duration.ofDays(30))).build());
        assertThat(quotas.periodStart("u1")).isEqualTo(NOW);
        quotas.consume("u1", "api-calls", 1);
        assertThat(usage.all("u1", NOW)).containsEntry("api-calls", 1L);
        assertThat(usage.all("u1", monthStart)).isEmpty();
    }
}
