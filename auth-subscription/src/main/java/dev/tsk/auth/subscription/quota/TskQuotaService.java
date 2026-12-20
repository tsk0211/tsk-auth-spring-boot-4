package dev.tsk.auth.subscription.quota;

import dev.tsk.auth.core.model.SubscriptionPlan;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.core.port.SubscriptionStore;
import dev.tsk.auth.core.port.UsageStore;
import dev.tsk.auth.subscription.enforce.EnforcementMode;
import dev.tsk.auth.subscription.enforce.EnforcementModeSource;
import dev.tsk.auth.subscription.entitle.Entitlements;
import dev.tsk.auth.subscription.notify.SubscriptionNotifier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Default {@link QuotaService}. The limit comes from {@link Entitlements} (the free plan's when the subscription has run
 * out). The user is told once, when a use reaches or passes the limit; in warn mode passing it is also logged.
 */
public class TskQuotaService implements QuotaService {

    private static final Logger log = LoggerFactory.getLogger(TskQuotaService.class);

    private final UsageStore usage;
    private final Entitlements entitlements;
    private final SubscriptionStore subscriptions;
    private final EnforcementModeSource modes;
    private final SubscriptionNotifier notifier;
    private final Clock clock;

    public TskQuotaService(UsageStore usage, Entitlements entitlements, SubscriptionStore subscriptions, EnforcementModeSource modes,
                           SubscriptionNotifier notifier, Clock clock) {
        this.usage = usage;
        this.entitlements = entitlements;
        this.subscriptions = subscriptions;
        this.modes = modes;
        this.notifier = notifier;
        this.clock = clock;
    }

    @Override
    public QuotaResult consume(String userId, String key, long amount) {
        if (amount <= 0) throw new IllegalArgumentException("amount must be positive");
        Instant period = periodStart(userId);
        long limit = entitlements.quota(userId, key);
        long before = usage.get(userId, key, period);
        boolean passes = limit > 0 && before + amount > limit;
        EnforcementMode mode = modes.current();
        if (passes && mode == EnforcementMode.ENFORCE) {
            if (before < limit) notifier.limitReached(userId, key, limit);
            return new QuotaResult(key, before, limit, false, period);
        }
        long after = usage.add(userId, key, period, amount);
        if (limit > 0 && before < limit && after >= limit) notifier.limitReached(userId, key, limit);
        if (passes && mode == EnforcementMode.WARN) {
            log.warn("[tsk-auth/subscription] User {} is over quota {} ({} of {})", userId, key, after, limit);
        }
        return new QuotaResult(key, after, limit, true, period);
    }

    @Override
    public QuotaResult check(String userId, String key) {
        Instant period = periodStart(userId);
        long limit = entitlements.quota(userId, key);
        long used = usage.get(userId, key, period);
        return new QuotaResult(key, used, limit, limit <= 0 || used < limit || modes.current() != EnforcementMode.ENFORCE, period);
    }

    @Override
    public Map<String, QuotaResult> usage(String userId) {
        Map<String, QuotaResult> out = new LinkedHashMap<>();
        Map<String, Long> quotas = entitlements.plan(userId).map(SubscriptionPlan::getQuotas).orElse(Map.of());
        quotas.keySet().stream().sorted().forEach(k -> out.put(k, check(userId, k)));
        return out;
    }

    /** The start of the user's paid period, or the start of the calendar month (UTC) when there is none. */
    Instant periodStart(String userId) {
        SubscriptionRecord rec = subscriptions.find(userId).orElse(null);
        if (rec != null && rec.periodStart() != null && rec.periodEnd() != null) return rec.periodStart();
        LocalDate today = LocalDate.ofInstant(clock.instant(), ZoneOffset.UTC);
        return today.withDayOfMonth(1).atStartOfDay(ZoneOffset.UTC).toInstant();
    }
}
