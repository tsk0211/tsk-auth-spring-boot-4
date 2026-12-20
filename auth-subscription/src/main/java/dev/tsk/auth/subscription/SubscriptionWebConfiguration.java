package dev.tsk.auth.subscription;

import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.core.port.SubscriptionStore;
import dev.tsk.auth.core.port.SubscriptionUpdatePort;
import dev.tsk.auth.subscription.enforce.EnforcementModeSource;
import dev.tsk.auth.subscription.entitle.Entitlements;
import dev.tsk.auth.subscription.entitle.TskFeatureInterceptor;
import dev.tsk.auth.subscription.lifecycle.SubscriptionLifecycle;
import dev.tsk.auth.subscription.plan.PlanAdmin;
import dev.tsk.auth.subscription.quota.QuotaService;
import dev.tsk.auth.subscription.web.SubscriptionAdminApi;
import dev.tsk.auth.subscription.web.SubscriptionSelfApi;
import dev.tsk.auth.subscription.web.TskSubscriptionAdminController;
import dev.tsk.auth.subscription.web.TskSubscriptionSelfController;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * The subscription endpoints, in a servlet application with Spring Security and auth-spring: the plan admin API
 * ({@code plan:write}), the signed-in user's own API, and the {@code @RequiresFeature} check.
 */
@AutoConfiguration(afterName = "dev.tsk.auth.subscription.SubscriptionFeaturesAutoConfiguration")
@ConditionalOnProperty(prefix = "tsk.auth.subscription", name = "enabled", havingValue = "true")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(name = {"org.springframework.web.bind.annotation.RestController", "dev.tsk.auth.spring.authorize.Authorize",
        "org.springframework.security.core.Authentication"})
public class SubscriptionWebConfiguration {

    @Bean
    @ConditionalOnMissingBean(SubscriptionAdminApi.class)
    @ConditionalOnProperty(prefix = "tsk.auth.subscription.admin", name = "enabled", havingValue = "true", matchIfMissing = true)
    public TskSubscriptionAdminController tskSubscriptionAdminController(PlanAdmin plans, SubscriptionUpdatePort updates,
                                                                         SubscriptionStore store, SubscriptionPort port,
                                                                         EnforcementModeSource modes, TskSubscriptionProperties props) {
        return new TskSubscriptionAdminController(plans, updates, store, port, modes, props.getHistoryLimit());
    }

    @Bean
    @ConditionalOnMissingBean(SubscriptionSelfApi.class)
    @ConditionalOnBean(QuotaService.class)
    @ConditionalOnProperty(prefix = "tsk.auth.subscription.self", name = "enabled", havingValue = "true", matchIfMissing = true)
    public TskSubscriptionSelfController tskSubscriptionSelfController(SubscriptionLifecycle lifecycle, SubscriptionUpdatePort updates,
                                                                       SubscriptionPort port, Entitlements entitlements,
                                                                       QuotaService quotas, PlanCatalog catalog) {
        return new TskSubscriptionSelfController(lifecycle, updates, port, entitlements, quotas, catalog);
    }

    @Bean
    @ConditionalOnMissingBean(name = "tskFeatureCheck")
    public WebMvcConfigurer tskFeatureCheck(Entitlements entitlements) {
        TskFeatureInterceptor interceptor = new TskFeatureInterceptor(entitlements);
        return new WebMvcConfigurer() {
            @Override
            public void addInterceptors(InterceptorRegistry registry) {
                registry.addInterceptor(interceptor);
            }
        };
    }
}
