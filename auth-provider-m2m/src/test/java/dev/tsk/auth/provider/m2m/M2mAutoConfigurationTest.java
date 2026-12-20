package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.port.ApiKeyStore;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.SubscriptionPort;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.util.OptionalInt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/** How the API-key limit, rate monitor and endpoints are wired: plan > property > default of 10. */
class M2mAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(M2mAutoConfiguration.class))
            .withBean(ApiKeyStore.class, FakeApiKeyStore::new)
            .withBean(AuthEventPublisher.class, () -> mock(AuthEventPublisher.class))
            .withPropertyValues("tsk.auth.providers.m2m.api-keys-enabled=true");

    private static SubscriptionPort plan(int maxApiKeys) {
        return new SubscriptionPort() {
            @Override public SubscriptionInfo getForUser(String userId) { return SubscriptionInfo.freeTier(userId); }
            @Override public boolean canCreateSession(String userId, int n) { return true; }
            @Override public OptionalInt maxApiKeys(String userId) { return OptionalInt.of(maxApiKeys); }
        };
    }

    @Test
    void theDefaultLimitIsTenAndEverythingIsWired() {
        runner.run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(ApiKeyService.class).maxActiveKeysFor("u1")).isEqualTo(10);
            assertThat(ctx).hasSingleBean(ApiKeyApi.class);
            assertThat(ctx).hasSingleBean(ApiKeyAuthFilter.class);
            assertThat(ctx).hasSingleBean(ApiKeyRateMonitor.class);
        });
    }

    @Test
    void thePropertyOverridesTheDefault() {
        runner.withPropertyValues("tsk.auth.providers.m2m.max-api-keys-per-user=3").run(ctx ->
                assertThat(ctx.getBean(ApiKeyService.class).maxActiveKeysFor("u1")).isEqualTo(3));
    }

    @Test
    void aSubscriptionPlanBeanOverridesBothTheDefaultAndTheProperty() {
        runner.withBean(SubscriptionPort.class, () -> plan(25))
                .withPropertyValues("tsk.auth.providers.m2m.max-api-keys-per-user=3")
                .run(ctx -> assertThat(ctx.getBean(ApiKeyService.class).maxActiveKeysFor("u1")).isEqualTo(25));
    }

    @Test
    void nothingIsRegisteredWhenApiKeysAreNotEnabled() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(M2mAutoConfiguration.class))
                .withBean(ApiKeyStore.class, FakeApiKeyStore::new)
                .withBean(AuthEventPublisher.class, () -> mock(AuthEventPublisher.class))
                .run(ctx -> {
                    assertThat(ctx).doesNotHaveBean(ApiKeyService.class);
                    assertThat(ctx).doesNotHaveBean(ApiKeyApi.class);
                });
    }
}
