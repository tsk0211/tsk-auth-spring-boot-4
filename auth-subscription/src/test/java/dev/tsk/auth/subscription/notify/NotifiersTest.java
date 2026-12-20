package dev.tsk.auth.subscription.notify;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.subscription.support.MemoryRoles;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class NotifiersTest {

    private final List<AuthEvent> events = new ArrayList<>();

    @Test
    void eachUserNoticeIsOneEventWithThePlan() {
        TskSubscriptionNotifier n = new TskSubscriptionNotifier(events::add, " https://app.example/pay ");

        n.started("u1", "pro", true);
        n.renewed("u1", "pro");
        n.paymentFailed("u1", "pro");
        n.removed("u1", "pro", "payment_failed");
        n.cancelled("u1", "pro");
        n.expired("u1", "pro", "trial_ended");
        n.limitReached("u1", "api-calls", 100);

        assertThat(events).extracting(AuthEvent::type).containsExactly(EventType.SUBSCRIPTION_STARTED, EventType.SUBSCRIPTION_RENEWED,
                EventType.SUBSCRIPTION_PAYMENT_FAILED, EventType.SUBSCRIPTION_REMOVED, EventType.SUBSCRIPTION_CANCELLED,
                EventType.SUBSCRIPTION_EXPIRED, EventType.SUBSCRIPTION_LIMIT_REACHED);
        assertThat(events.get(0).metadata()).containsEntry("plan", "pro").containsEntry("trial", "true");
        assertThat(events.get(2).metadata()).containsEntry("payUrl", "https://app.example/pay");
        assertThat(events.get(3).metadata()).containsEntry("reason", "payment_failed");
        assertThat(events.get(6).metadata()).containsEntry("quota", "api-calls").containsEntry("limit", "100");
        assertThat(events).allMatch(e -> "u1".equals(e.userId()) && "subscription".equals(e.provider()));
    }

    @Test
    void withoutAPayLinkNoneIsSentAndAFailingPublisherIsSwallowed() {
        new TskSubscriptionNotifier(events::add, " ").paymentFailed("u1", null);
        assertThat(events.get(0).metadata()).isEmpty();

        new TskSubscriptionNotifier(e -> { throw new IllegalStateException("kafka down"); }, null).renewed("u1", "pro");
    }

    @Test
    void everyHolderOfAPlanWritingRoleIsToldOnce() {
        MemoryRoles roles = new MemoryRoles().role("OWNER", "plan:write").role("ADMIN", "plan:*").role("BILLING", "plan:write")
                .role("USER", "data:read")
                .holds("owner", "OWNER").holds("ana", "ADMIN").holds("ana", "BILLING").holds("bob", "USER")
                .holds(PrincipalRef.of("client", "c1"), "ADMIN", Relationship.EFFECT_ALLOW, Relationship.STATUS_ACTIVE)
                .holds(PrincipalRef.user("gone"), "ADMIN", Relationship.EFFECT_ALLOW, Relationship.STATUS_REVOKED)
                .holds(PrincipalRef.user("denied"), "ADMIN", Relationship.EFFECT_DENY, Relationship.STATUS_ACTIVE);
        TskPlanChangeNotifier n = new TskPlanChangeNotifier(roles, roles, events::add, Permission.parse("plan:write"));

        n.planChanged("pro", "v1 -> v2", "owner");

        assertThat(events).extracting(AuthEvent::userId).containsExactlyInAnyOrder("owner", "ana");
        assertThat(events).allMatch(e -> e.type() == EventType.SUBSCRIPTION_PLAN_CHANGED);
        assertThat(events.get(0).metadata()).containsEntry("plan", "pro").containsEntry("change", "v1 -> v2").containsEntry("actor", "owner");

        events.clear();
        n.planChanged("pro", null, null);
        assertThat(events.get(0).metadata()).containsOnlyKeys("plan");
    }

    @Test
    void aFailureWhileTellingTheAdminsNeverStopsThePlanChange() {
        MemoryRoles roles = new MemoryRoles().role("ADMIN", "plan:write").holds("ana", "ADMIN");
        new TskPlanChangeNotifier(roles, roles, e -> { throw new IllegalStateException("down"); }, Permission.parse("plan:write"))
                .planChanged("pro", "x", "y");
    }
}
