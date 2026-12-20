package dev.tsk.auth.subscription;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.core.port.SubscriptionUpdatePort;
import dev.tsk.auth.subscription.enforce.EnforcementMode;
import dev.tsk.auth.subscription.enforce.EnforcementModeSource;
import dev.tsk.auth.subscription.enforce.PlanChangePolicy;
import dev.tsk.auth.subscription.entitle.Entitlements;
import dev.tsk.auth.subscription.lifecycle.SubscriptionLifecycle;
import dev.tsk.auth.subscription.notify.PlanChangeNotifier;
import dev.tsk.auth.subscription.payments.PlanPaymentsConfiguration;
import dev.tsk.auth.subscription.payments.TskPaymentsBillingGateway;
import dev.tsk.auth.subscription.payments.TskPlanPayableResolver;
import dev.tsk.auth.subscription.payments.TskPlanPaymentListener;
import dev.tsk.auth.subscription.payments.TskPlanRecurringListener;
import dev.tsk.auth.subscription.plan.PlanAdmin;
import dev.tsk.auth.subscription.plan.TskPlanPermissions;
import dev.tsk.auth.subscription.quota.QuotaService;
import dev.tsk.auth.subscription.renewal.RenewalHandler;
import dev.tsk.auth.subscription.renewal.TskRenewalJob;
import dev.tsk.auth.subscription.store.JdbcPlanStore;
import dev.tsk.auth.subscription.store.JdbcUsageStore;
import dev.tsk.auth.subscription.support.MemoryRoles;
import dev.tsk.auth.subscription.support.SubscriptionDb;
import dev.tsk.auth.subscription.web.TskSubscriptionAdminController;
import dev.tsk.auth.subscription.web.TskSubscriptionSelfController;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** The module wired end to end on a real (in-memory) database. */
class SubscriptionStoreAutoConfigurationTest {

    private final SubscriptionDb db = new SubscriptionDb();
    private final MemoryRoles roles = new MemoryRoles().role("OWNER").role("ADMIN").role("USER").holds("a1", "ADMIN");
    private final List<AuthEventPublisher.AuthEvent> events = new java.util.ArrayList<>();

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SubscriptionAutoConfiguration.class, SubscriptionStoreAutoConfiguration.class,
                    SubscriptionFeaturesAutoConfiguration.class, SubscriptionWebConfiguration.class, PlanPaymentsConfiguration.class))
            .withBean(JdbcTemplate.class, () -> db.jdbc)
            .withBean(MemoryRoles.class, () -> roles)
            .withBean(AuthEventPublisher.class, () -> events::add)
            .withPropertyValues("tsk.auth.subscription.enabled=true");

    @Test
    void everythingIsWiredAndTheFreePlanAndPlanWriteAreSetUp() {
        runner.withPropertyValues("tsk.auth.subscription.enforcement.mode=warn",
                        "tsk.auth.subscription.enforcement.grace-period=3d",
                        "tsk.auth.subscription.enforcement.runtime-override=true",
                        "tsk.auth.subscription.cache-ttl=30s", "tsk.auth.subscription.plan-change-policy=immediate",
                        "tsk.auth.subscription.history-limit=5", "tsk.auth.subscription.renewal.wait=2d",
                        "tsk.auth.subscription.renewal.pay-url=https://app.example/pay",
                        "tsk.auth.subscription.checkout.success-url=https://app.example/ok")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(SubscriptionPort.class)).isInstanceOf(TskSubscriptionService.class);
                    assertThat(ctx).hasSingleBean(JdbcPlanStore.class).hasSingleBean(JdbcUsageStore.class).hasSingleBean(PlanAdmin.class)
                            .hasSingleBean(SubscriptionUpdatePort.class).hasSingleBean(TskSubscriptionAdminController.class)
                            .hasSingleBean(TskSubscriptionSelfController.class).hasSingleBean(Entitlements.class)
                            .hasSingleBean(QuotaService.class).hasSingleBean(SubscriptionLifecycle.class)
                            .hasSingleBean(RenewalHandler.class).hasSingleBean(TskRenewalJob.class)
                            .hasSingleBean(PlanChangeNotifier.class).hasBean("tskFeatureCheck");
                    assertThat(ctx.getBean("tskFeatureCheck")).isInstanceOf(WebMvcConfigurer.class);
                    assertThat(ctx.getBean(PlanCatalog.class).plan("free")).as("created at start").isPresent();
                    assertThat(ctx.getBean(EnforcementModeSource.class).current()).isEqualTo(EnforcementMode.WARN);
                    assertThat(ctx.getBean(SubscriptionPort.class).getForUser("u1").getPlanId()).isEqualTo("free");
                    assertThat(roles.permissionsForRole("ADMIN")).contains(Permission.parse(TskPlanPermissions.PLAN_WRITE));
                    assertThat(roles.permissionsForRole("USER")).isEmpty();

                    TskSubscriptionProperties props = ctx.getBean(TskSubscriptionProperties.class);
                    assertThat(props.getFreePlan()).isEqualTo("free");
                    assertThat(props.getCacheTtl()).isEqualTo(Duration.ofSeconds(30));
                    assertThat(props.getPlanChangePolicy()).isEqualTo(PlanChangePolicy.IMMEDIATE);
                    assertThat(props.getHistoryLimit()).isEqualTo(5);
                    assertThat(props.getEnforcement().getGracePeriod()).isEqualTo(Duration.ofDays(3));
                    assertThat(props.getEnforcement().isRuntimeOverride()).isTrue();
                    assertThat(props.getRenewal().getWait()).isEqualTo(Duration.ofDays(2));
                    assertThat(props.getRenewal().getRetryWindow()).isEqualTo(Duration.ofDays(3));
                    assertThat(props.getRenewal().getCheckInterval()).isEqualTo(Duration.ofDays(1));
                    assertThat(props.getRenewal().getBatchSize()).isEqualTo(100);
                    assertThat(props.getRenewal().isJobEnabled()).isTrue();
                    assertThat(props.getRenewal().getPayUrl()).isEqualTo("https://app.example/pay");
                    assertThat(props.getCheckout().getSuccessUrl()).isEqualTo("https://app.example/ok");
                    assertThat(props.getCheckout().getCancelUrl()).isNull();
                    assertThat(props.getAdmin().isEnabled()).isTrue();
                    assertThat(props.getAdmin().getGrantTo()).containsExactly("OWNER", "ADMIN");
                    assertThat(props.getSelf().isEnabled()).isTrue();

                    ctx.getBean(PlanAdmin.class).create(new dev.tsk.auth.subscription.plan.PlanRequest("gold", "Gold", null, null, null,
                            null, null, null, null, null, null, null, null, null), "owner");
                    assertThat(events).anyMatch(e -> e.type() == AuthEventPublisher.EventType.SUBSCRIPTION_PLAN_CHANGED
                            && e.userId().equals("a1"));
                    ctx.getBean(dev.tsk.auth.subscription.notify.SubscriptionNotifier.class).renewed("u1", "gold");
                    assertThat(events).last().extracting(AuthEventPublisher.AuthEvent::type)
                            .isEqualTo(AuthEventPublisher.EventType.SUBSCRIPTION_RENEWED);
                    org.springframework.web.servlet.config.annotation.InterceptorRegistry registry =
                            new org.springframework.web.servlet.config.annotation.InterceptorRegistry();
                    ((WebMvcConfigurer) ctx.getBean("tskFeatureCheck")).addInterceptors(registry);
                });
    }

    @Test
    void theEndpointsAndTheJobCanBeSwitchedOff() {
        runner.withPropertyValues("tsk.auth.subscription.admin.enabled=false", "tsk.auth.subscription.self.enabled=false",
                        "tsk.auth.subscription.renewal.job-enabled=false")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).doesNotHaveBean(TskSubscriptionAdminController.class)
                            .doesNotHaveBean(TskSubscriptionSelfController.class).doesNotHaveBean(TskRenewalJob.class);
                });
    }

    @Test
    void withoutRolesThereIsNoPermissionSetupOrAdminNotice() {
        new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(SubscriptionAutoConfiguration.class, SubscriptionStoreAutoConfiguration.class,
                        SubscriptionFeaturesAutoConfiguration.class))
                .withBean(JdbcTemplate.class, () -> db.jdbc)
                .withPropertyValues("tsk.auth.subscription.enabled=true")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).doesNotHaveBean(TskPlanPermissions.class).doesNotHaveBean(PlanChangeNotifier.class);
                    assertThat(ctx.getBean(Entitlements.class).plan("u1")).as("the free plan").isPresent();
                    ctx.getBean(dev.tsk.auth.subscription.notify.SubscriptionNotifier.class).renewed("u1", "free");
                });
    }

    @Test
    void plansAreSoldThroughPaymentsWhenTheBridgeIsOn() {
        runner.withPropertyValues("tsk.payments.enabled=true", "tsk.payments.subscription-bridge=true")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).hasSingleBean(TskPlanPayableResolver.class).hasSingleBean(TskPlanPaymentListener.class)
                            .hasSingleBean(TskPaymentsBillingGateway.class).hasSingleBean(TskPlanRecurringListener.class);
                    assertThat(ctx.getBean(TskPaymentsBillingGateway.class).providers()).isEmpty();
                });
    }

    @Test
    void withoutAnyStoreItStopsWithAClearMessage() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(SubscriptionAutoConfiguration.class))
                .withPropertyValues("tsk.auth.subscription.enabled=true")
                .run(ctx -> assertThat(ctx).hasFailed().getFailure().rootCause()
                        .hasMessageContaining("needs a subscription store"));
    }

    @Test
    void everySettingCanBeSet() {
        TskSubscriptionProperties p = new TskSubscriptionProperties();
        p.setFreePlan("basic");
        p.getRenewal().setRetryWindow(Duration.ofDays(1));
        p.getRenewal().setCheckInterval(Duration.ofHours(6));
        p.getRenewal().setBatchSize(5);
        p.getRenewal().setJobEnabled(false);
        p.getCheckout().setCancelUrl("https://app/no");
        p.getAdmin().setGrantTo(List.of("BILLING"));
        p.getSelf().setEnabled(false);
        p.getEnforcement().setMode(EnforcementMode.ENFORCE);

        assertThat(p.getFreePlan()).isEqualTo("basic");
        assertThat(p.getRenewal().getRetryWindow()).isEqualTo(Duration.ofDays(1));
        assertThat(p.getRenewal().getCheckInterval()).isEqualTo(Duration.ofHours(6));
        assertThat(p.getRenewal().getBatchSize()).isEqualTo(5);
        assertThat(p.getRenewal().isJobEnabled()).isFalse();
        assertThat(p.getCheckout().getCancelUrl()).isEqualTo("https://app/no");
        assertThat(p.getAdmin().getGrantTo()).containsExactly("BILLING");
        assertThat(p.getSelf().isEnabled()).isFalse();
        assertThat(p.getEnforcement().getMode()).isEqualTo(EnforcementMode.ENFORCE);
    }
}
