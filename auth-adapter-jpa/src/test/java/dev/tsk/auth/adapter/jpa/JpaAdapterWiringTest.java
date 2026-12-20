package dev.tsk.auth.adapter.jpa;

import dev.tsk.auth.adapter.jpa.entity.TskJpaUser;
import dev.tsk.auth.adapter.jpa.repository.*;
import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.port.*;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.payments.port.PaymentSettingStore;
import dev.tsk.payments.port.PaymentStore;
import dev.tsk.payments.port.WebhookEventStore;
import jakarta.persistence.EntityManager;
import jakarta.persistence.metamodel.EntityType;
import jakarta.persistence.metamodel.Metamodel;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** On a JPA application every store comes from this adapter, and the machine-client and payment stores only when switched on. */
class JpaAdapterWiringTest {

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static EntityManager entityManager() {
        EntityManager em = mock(EntityManager.class);
        Metamodel metamodel = mock(Metamodel.class);
        EntityType user = mock(EntityType.class);
        when(user.getJavaType()).thenReturn(TskJpaUser.class);
        when(user.getName()).thenReturn("TskJpaUser");
        when(metamodel.getEntities()).thenReturn((Set) Set.of(user));
        when(metamodel.entity(any(Class.class))).thenReturn(user);
        when(em.getMetamodel()).thenReturn(metamodel);
        return em;
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withClassLoader(new FilteredClassLoader(Flyway.class))
            .withConfiguration(AutoConfigurations.of(JpaIdAssignerFallbackAutoConfiguration.class, JpaAdapterAutoConfiguration.class))
            .withBean(EntityManager.class, JpaAdapterWiringTest::entityManager)
            .withBean(JpaUserCredentialRepository.class, () -> mock(JpaUserCredentialRepository.class))
            .withBean(JpaFactorRepository.class, () -> mock(JpaFactorRepository.class))
            .withBean(JpaLinkedIdentityRepository.class, () -> mock(JpaLinkedIdentityRepository.class))
            .withBean(JpaAuthSessionRepository.class, () -> mock(JpaAuthSessionRepository.class))
            .withBean(JpaApiKeyRepository.class, () -> mock(JpaApiKeyRepository.class))
            .withBean(JpaOAuth2ClientRepository.class, () -> mock(JpaOAuth2ClientRepository.class))
            .withBean(JpaNotificationPreferenceRepository.class, () -> mock(JpaNotificationPreferenceRepository.class))
            .withBean(JpaTokenCutoffRepository.class, () -> mock(JpaTokenCutoffRepository.class))
            .withBean(JpaEmailTemplateRepository.class, () -> mock(JpaEmailTemplateRepository.class))
            .withBean(JpaEmailVerificationTokenRepository.class, () -> mock(JpaEmailVerificationTokenRepository.class))
            .withBean(JpaSigningKeyRepository.class, () -> mock(JpaSigningKeyRepository.class))
            .withBean(JpaEmailOutboxRepository.class, () -> mock(JpaEmailOutboxRepository.class))
            .withBean(JpaPaymentRepository.class, () -> mock(JpaPaymentRepository.class))
            .withBean(JpaPaymentWebhookEventRepository.class, () -> mock(JpaPaymentWebhookEventRepository.class))
            .withBean(JpaPaymentSettingRepository.class, () -> mock(JpaPaymentSettingRepository.class));

    @Test
    void everyAuthStoreComesFromTheAdapter() {
        runner.run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(IdAssigner.class).hasSingleBean(UserType.class).hasSingleBean(UserStore.class)
                    .hasSingleBean(CredentialStore.class).hasSingleBean(FactorStore.class).hasSingleBean(IdentityStore.class)
                    .hasSingleBean(RolePermissionPort.class).hasSingleBean(RelationshipPort.class).hasSingleBean(PolicyPort.class)
                    .hasSingleBean(SessionStore.class).hasSingleBean(NotificationPreferenceStore.class)
                    .hasSingleBean(TokenCutoffStore.class).hasSingleBean(EmailTemplateStore.class)
                    .hasSingleBean(EmailVerificationStore.class).hasSingleBean(SigningKeyStore.class)
                    .doesNotHaveBean(ApiKeyStore.class).doesNotHaveBean(OAuth2ClientStore.class)
                    .doesNotHaveBean(PaymentStore.class);
            assertThat(ctx.getBean(UserType.class).type()).isEqualTo(TskJpaUser.class);
        });
    }

    @Test
    void machineClientOutboxAndPaymentStoresComeWhenSwitchedOn() {
        runner.withPropertyValues("tsk.auth.providers.m2m.api-keys-enabled=true",
                "tsk.auth.providers.m2m.client-credentials-enabled=true", "tsk.email.outbox.store=jpa",
                "tsk.payments.enabled=true", "tsk.payments.store=jpa").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(ApiKeyStore.class).hasSingleBean(OAuth2ClientStore.class)
                    .hasSingleBean(dev.tsk.email.outbox.EmailOutboxStore.class)
                    .hasSingleBean(PaymentStore.class).hasSingleBean(WebhookEventStore.class)
                    .hasSingleBean(PaymentSettingStore.class);
        });
    }
}
