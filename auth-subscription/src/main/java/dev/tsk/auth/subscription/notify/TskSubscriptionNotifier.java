package dev.tsk.auth.subscription.notify;

import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.LinkedHashMap;
import java.util.Map;

/** Default {@link SubscriptionNotifier}: one auth event per notice, with the plan (and the pay link) as metadata. */
public class TskSubscriptionNotifier implements SubscriptionNotifier {

    static final String PROVIDER = "subscription";
    private static final Logger log = LoggerFactory.getLogger(TskSubscriptionNotifier.class);

    private final AuthEventPublisher publisher;
    private final String payUrl;

    public TskSubscriptionNotifier(AuthEventPublisher publisher, String payUrl) {
        this.publisher = publisher;
        this.payUrl = payUrl == null || payUrl.isBlank() ? null : payUrl.trim();
    }

    @Override
    public void started(String userId, String plan, boolean trial) {
        send(EventType.SUBSCRIPTION_STARTED, userId, meta(plan, "trial", String.valueOf(trial)));
    }

    @Override
    public void renewed(String userId, String plan) {
        send(EventType.SUBSCRIPTION_RENEWED, userId, meta(plan, null, null));
    }

    @Override
    public void paymentFailed(String userId, String plan) {
        send(EventType.SUBSCRIPTION_PAYMENT_FAILED, userId, meta(plan, "payUrl", payUrl));
    }

    @Override
    public void removed(String userId, String plan, String reason) {
        send(EventType.SUBSCRIPTION_REMOVED, userId, meta(plan, "reason", reason));
    }

    @Override
    public void cancelled(String userId, String plan) {
        send(EventType.SUBSCRIPTION_CANCELLED, userId, meta(plan, null, null));
    }

    @Override
    public void expired(String userId, String plan, String reason) {
        send(EventType.SUBSCRIPTION_EXPIRED, userId, meta(plan, "reason", reason));
    }

    @Override
    public void limitReached(String userId, String quota, long limit) {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("quota", quota);
        m.put("limit", String.valueOf(limit));
        send(EventType.SUBSCRIPTION_LIMIT_REACHED, userId, m);
    }

    private static Map<String, String> meta(String plan, String key, String value) {
        Map<String, String> m = new LinkedHashMap<>();
        if (plan != null) m.put("plan", plan);
        if (key != null && value != null) m.put(key, value);
        return m;
    }

    private void send(EventType type, String userId, Map<String, String> metadata) {
        try {
            publisher.publish(AuthEvent.of(type, userId, PROVIDER, null, null, true, Map.copyOf(metadata)));
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/subscription] Could not publish {} for {}: {}", type, userId, e.toString());
        }
    }
}
