package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.port.ApiKeyStore;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.OAuth2ClientStore;
import dev.tsk.auth.core.port.TokenService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import dev.tsk.auth.core.port.SubscriptionPort;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Registers M2M beans when configured.
 *
 * API Keys:   tsk.auth.providers.m2m.api-keys-enabled=true   + ApiKeyStore bean present
 * Client Credentials: tsk.auth.providers.m2m.client-credentials-enabled=true + OAuth2ClientStore present
 */
@AutoConfiguration
public class M2mAutoConfiguration {

    // ── API Keys ──────────────────────────────────────────────────────────────

    @Bean
    @ConditionalOnMissingBean(ApiKeyService.class)
    @ConditionalOnProperty(prefix = "tsk.auth.providers.m2m", name = "api-keys-enabled",
            havingValue = "true")
    @ConditionalOnBean(ApiKeyStore.class)
    public ApiKeyService apiKeyService(ApiKeyStore apiKeyStore,
                                       ObjectProvider<SubscriptionPort> subscriptionPort,
                                       ObjectProvider<dev.tsk.auth.core.id.IdAssigner> ids,
                                       Environment env) {
        // Limit on active keys per user: the user's subscription plan when a SubscriptionPort bean exists
        // (the subscription module is enabled), otherwise tsk.auth.providers.m2m.max-api-keys-per-user (10).
        int fallback = env.getProperty("tsk.auth.providers.m2m.max-api-keys-per-user", Integer.class,
                ApiKeyService.DEFAULT_MAX_ACTIVE_KEYS);
        return new ApiKeyService(apiKeyStore, subscriptionPort.getIfAvailable(), fallback,
                ids.getIfAvailable(dev.tsk.auth.core.id.IdAssigner::withDefaults));
    }

    /** Raises API_KEY_RATE_ANOMALY when one key exceeds the per-minute threshold (default 1000). */
    @Bean
    @ConditionalOnMissingBean(ApiKeyRateMonitor.class)
    @ConditionalOnBean(ApiKeyService.class)
    public ApiKeyRateMonitor apiKeyRateMonitor(Environment env) {
        int threshold = env.getProperty("tsk.auth.providers.m2m.rate-alert-threshold", Integer.class,
                ApiKeyRateMonitor.DEFAULT_THRESHOLD);
        long cooldownMinutes = env.getProperty("tsk.auth.providers.m2m.rate-alert-cooldown-minutes", Long.class,
                ApiKeyRateMonitor.DEFAULT_COOLDOWN.toMinutes());
        return new ApiKeyRateMonitor(threshold, Duration.ofMinutes(cooldownMinutes), Clock.systemUTC());
    }

    @Bean
    @ConditionalOnMissingBean(ApiKeyAuthFilter.class)
    @ConditionalOnBean(ApiKeyService.class)
    @ConditionalOnClass(SecurityFilterChain.class)
    public ApiKeyAuthFilter apiKeyAuthFilter(ApiKeyService apiKeyService,
                                             AuthEventPublisher eventPublisher,
                                             ApiKeyRateMonitor rateMonitor,
                                             org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.port.VerifiedEmailGate> gate,
                                             org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.port.UserStore> users) {
        return new ApiKeyAuthFilter(apiKeyService, eventPublisher, rateMonitor, gate.getIfAvailable(), users.getIfAvailable());
    }

    /** {@code /accounts/{id}/apikeys}: a signed-in user's own keys. */
    @Bean
    @ConditionalOnMissingBean(ApiKeyApi.class)
    @ConditionalOnBean(ApiKeyService.class)
    public TskApiKeyController apiKeyController(ApiKeyService service, AuthEventPublisher eventPublisher, Environment env) {
        List<String> allowedScopes = Binder.get(env)
                .bind("tsk.auth.providers.m2m.allowed-scopes", Bindable.listOf(String.class)).orElse(List.of());
        return new TskApiKeyController(service, eventPublisher, allowedScopes);
    }

    // ── Client Credentials ────────────────────────────────────────────────────

    @Bean
    @ConditionalOnMissingBean(ClientCredentialsService.class)
    @ConditionalOnProperty(prefix = "tsk.auth.providers.m2m", name = "client-credentials-enabled",
            havingValue = "true")
    @ConditionalOnBean({ OAuth2ClientStore.class, TokenService.class })
    public ClientCredentialsService clientCredentialsService(OAuth2ClientStore clientStore,
                                                             TokenService tokenService,
                                                             ObjectProvider<AttemptTracker> trackerProvider,
                                                             ObjectProvider<dev.tsk.auth.core.id.IdAssigner> ids) {
        return new ClientCredentialsService(clientStore, tokenService, trackerProvider.getIfAvailable(),
                ids.getIfAvailable(dev.tsk.auth.core.id.IdAssigner::withDefaults));
    }

    @Bean
    @ConditionalOnMissingBean(ClientCredentialsApi.class)
    @ConditionalOnBean(ClientCredentialsService.class)
    public TskClientCredentialsController clientCredentialsController(ClientCredentialsService service) {
        return new TskClientCredentialsController(service);
    }

    /** {@code /admin/clients}: register / deactivate clients (needs system:config). */
    @Bean
    @ConditionalOnMissingBean(OAuthClientAdminApi.class)
    @ConditionalOnBean(ClientCredentialsService.class)
    public TskOAuthClientAdminController oauthClientAdminController(ClientCredentialsService service,
                                                                 AuthEventPublisher eventPublisher) {
        return new TskOAuthClientAdminController(service, eventPublisher);
    }
}
