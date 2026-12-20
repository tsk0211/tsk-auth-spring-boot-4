package dev.tsk.auth.adapter.jpa;

import dev.tsk.auth.core.model.BaseUser;
import java.util.List;
import dev.tsk.auth.adapter.jpa.repository.JpaApiKeyRepository;
import dev.tsk.auth.adapter.jpa.repository.JpaFactorRepository;
import dev.tsk.auth.adapter.jpa.store.JpaFactorStore;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.adapter.jpa.repository.JpaEmailVerificationTokenRepository;
import dev.tsk.auth.adapter.jpa.repository.JpaEmailTemplateRepository;
import dev.tsk.auth.adapter.jpa.repository.JpaTokenCutoffRepository;
import dev.tsk.auth.adapter.jpa.repository.JpaNotificationPreferenceRepository;
import dev.tsk.auth.adapter.jpa.store.JpaEmailTemplateStore;
import dev.tsk.auth.adapter.jpa.store.JpaTokenCutoffStore;
import dev.tsk.auth.adapter.jpa.store.JpaNotificationPreferenceStore;
import dev.tsk.auth.core.port.EmailTemplateStore;
import dev.tsk.auth.core.port.TokenCutoffStore;
import dev.tsk.auth.core.port.NotificationPreferenceStore;
import dev.tsk.auth.adapter.jpa.store.JpaEmailVerificationStore;
import dev.tsk.auth.core.port.EmailVerificationStore;
import dev.tsk.auth.adapter.jpa.repository.JpaAuthSessionRepository;
import dev.tsk.auth.adapter.jpa.repository.JpaOAuth2ClientRepository;
import dev.tsk.auth.adapter.jpa.repository.JpaUserCredentialRepository;
import dev.tsk.auth.adapter.jpa.store.GenericJpaUserStore;
import dev.tsk.auth.adapter.jpa.store.JpaApiKeyStore;
import dev.tsk.auth.adapter.jpa.store.JpaCredentialStore;
import dev.tsk.auth.adapter.jpa.store.JpaOAuth2ClientStore;
import dev.tsk.auth.adapter.jpa.store.JpaSessionStore;
import dev.tsk.auth.adapter.jpa.repository.JpaSigningKeyRepository;
import dev.tsk.auth.adapter.jpa.store.JpaSigningKeyStore;
import dev.tsk.auth.adapter.jpa.entity.TskJpaUser;
import dev.tsk.auth.core.port.ApiKeyStore;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.OAuth2ClientStore;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.SigningKeyStore;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.core.user.UserTypes;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.adapter.jpa.store.JpaPolicyStore;
import dev.tsk.auth.adapter.jpa.store.JpaRelationshipStore;
import dev.tsk.auth.adapter.jpa.store.JpaRolePermissionStore;
import jakarta.persistence.EntityManager;
import org.flywaydb.core.Flyway;
import dev.tsk.auth.adapter.jpa.schema.TskSqlSchemaPlaceholders;
import dev.tsk.auth.adapter.jpa.schema.TskVendorSqlSchemaPlaceholders;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.jpa.autoconfigure.EntityManagerFactoryDependsOnPostProcessor;
import org.springframework.context.annotation.Bean;
import org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration;
import org.springframework.context.annotation.Configuration;

import javax.sql.DataSource;
import java.util.Map;

/**
 * Auto-configures JPA stores when:
 *  - JPA (EntityManager) is on the classpath
 *  - MongoDB is NOT on the classpath
 *
 * Registers:
 *  - UserStore    → GenericJpaUserStore (queries entity by name via JPQL)
 *  - CredentialStore → JpaCredentialStore
 *  - SessionStore    → JpaSessionStore
 *  - Flyway for auth-owned tables (separate history table: flyway_schema_history_auth)
 *
 * @EntityScan is declared here so consuming apps don't need to add
 * dev.tsk.auth.adapter.jpa.entity to their own @SpringBootApplication scan.
 * @AutoConfigureBefore(HibernateJpaAutoConfiguration) ensures the entity packages
 * are registered before Hibernate builds the EntityManagerFactory.
 */
@AutoConfiguration(after = HibernateJpaAutoConfiguration.class)
@ConditionalOnClass(EntityManager.class)
@ConditionalOnMissingClass("org.springframework.data.mongodb.core.MongoTemplate")
@org.springframework.context.annotation.Import(JpaPaymentsConfiguration.class)
public class JpaAdapterAutoConfiguration {


    /**
     * The application's user class: the one entity that extends {@link JpaBaseUser}, or the default one. Nothing to
     * configure unless several entities extend it ({@code tsk.auth.user.type} then names the one to use).
     */
    @Bean
    @ConditionalOnMissingBean(UserType.class)
    @SuppressWarnings("unchecked")
    public UserType jpaUserType(EntityManager em, org.springframework.core.env.Environment env) {
        List<Class<? extends BaseUser>> candidates = new java.util.ArrayList<>();
        for (jakarta.persistence.metamodel.EntityType<?> entity : em.getMetamodel().getEntities()) {
            Class<?> c = entity.getJavaType();
            if (BaseUser.class.isAssignableFrom(c) && !java.lang.reflect.Modifier.isAbstract(c.getModifiers())) {
                candidates.add((Class<? extends BaseUser>) c);
            }
        }
        return new UserType(UserTypes.choose(candidates, TskJpaUser.class, env.getProperty(UserTypes.PROPERTY)));
    }

    @Bean
    @ConditionalOnMissingBean(UserStore.class)
    public UserStore jpaUserStore(EntityManager em, UserType userType, IdAssigner ids) {
        String entityName = em.getMetamodel().entity(userType.type()).getName();
        return new GenericJpaUserStore(em, entityName, ids);
    }

    @Bean
    @ConditionalOnMissingBean(CredentialStore.class)
    public CredentialStore jpaCredentialStore(JpaUserCredentialRepository repo) {
        return new JpaCredentialStore(repo);
    }

    @Bean
    @ConditionalOnMissingBean(FactorStore.class)
    public FactorStore jpaFactorStore(JpaFactorRepository repo) {
        return new JpaFactorStore(repo);
    }

    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.core.port.IdentityStore.class)
    public dev.tsk.auth.core.port.IdentityStore jpaIdentityStore(dev.tsk.auth.adapter.jpa.repository.JpaLinkedIdentityRepository repo) {
        return new dev.tsk.auth.adapter.jpa.store.JpaIdentityStore(repo);
    }

    @Bean
    @ConditionalOnMissingBean(RolePermissionPort.class)
    public RolePermissionPort jpaRolePermissionStore(EntityManager em) {
        return new JpaRolePermissionStore(em);
    }

    @Bean
    @ConditionalOnMissingBean(RelationshipPort.class)
    public RelationshipPort jpaRelationshipStore(EntityManager em) {
        return new JpaRelationshipStore(em);
    }

    @Bean
    @ConditionalOnMissingBean(PolicyPort.class)
    public PolicyPort jpaPolicyStore(EntityManager em) {
        return new JpaPolicyStore(em);
    }

    @Bean
    @ConditionalOnMissingBean(SessionStore.class)
    public SessionStore jpaSessionStore(JpaAuthSessionRepository repo) {
        return new JpaSessionStore(repo);
    }

    @Bean
    @ConditionalOnMissingBean(ApiKeyStore.class)
    @ConditionalOnProperty(prefix = "tsk.auth.providers.m2m", name = "api-keys-enabled",
            havingValue = "true")
    public ApiKeyStore jpaApiKeyStore(JpaApiKeyRepository repo) {
        return new JpaApiKeyStore(repo);
    }

    @Bean
    @ConditionalOnMissingBean(OAuth2ClientStore.class)
    @ConditionalOnProperty(prefix = "tsk.auth.providers.m2m", name = "client-credentials-enabled",
            havingValue = "true")
    public OAuth2ClientStore jpaOAuth2ClientStore(JpaOAuth2ClientRepository repo) {
        return new JpaOAuth2ClientStore(repo);
    }

    @Bean
    @ConditionalOnMissingBean(NotificationPreferenceStore.class)
    public NotificationPreferenceStore jpaNotificationPreferenceStore(JpaNotificationPreferenceRepository repo) {
        return new JpaNotificationPreferenceStore(repo);
    }

    @Bean
    @ConditionalOnMissingBean(TokenCutoffStore.class)
    public TokenCutoffStore jpaTokenCutoffStore(JpaTokenCutoffRepository repo) {
        return new JpaTokenCutoffStore(repo);
    }

    /** Used only by the optional auth-mailer module (editable email templates); harmless (one small table) when it isn't present. */
    @Bean
    @ConditionalOnMissingBean(EmailTemplateStore.class)
    public EmailTemplateStore jpaEmailTemplateStore(JpaEmailTemplateRepository repo) {
        return new JpaEmailTemplateStore(repo);
    }

    /** Used only by the optional auth-email module; harmless (one small table) when it isn't present. */
    @Bean
    @ConditionalOnMissingBean(EmailVerificationStore.class)
    public EmailVerificationStore jpaEmailVerificationStore(JpaEmailVerificationTokenRepository repo) {
        return new JpaEmailVerificationStore(repo);
    }

    @Bean
    @ConditionalOnMissingBean(SigningKeyStore.class)
    public SigningKeyStore jpaSigningKeyStore(JpaSigningKeyRepository repo) {
        return new JpaSigningKeyStore(repo);
    }

    /**
     * The email outbox in this database, when tsk-email is present and {@code tsk.email.outbox.store=jpa}. Nested so
     * nothing here touches tsk-email classes when that optional library is absent.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "dev.tsk.email.outbox.EmailOutboxStore")
    @ConditionalOnProperty(prefix = "tsk.email.outbox", name = "store", havingValue = "jpa")
    static class EmailOutboxConfig {

        @Bean
        @ConditionalOnMissingBean(dev.tsk.email.outbox.EmailOutboxStore.class)
        public dev.tsk.email.outbox.EmailOutboxStore jpaEmailOutboxStore(
                dev.tsk.auth.adapter.jpa.repository.JpaEmailOutboxRepository repo) {
            return new dev.tsk.auth.adapter.jpa.store.JpaEmailOutboxStore(repo);
        }
    }

    /**
     * Flyway beans isolated in a nested @Configuration so Spring never introspects
     * Flyway class references in method bodies/signatures when Flyway is absent —
     * prevents NoClassDefFoundError during bean type resolution (same pattern as
     * RedisConfig in AuthStateStoreAutoConfiguration).
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.flywaydb.core.Flyway")
    static class FlywayConfig {

        /** Column types per database for the one set of SQL migrations; override values with tsk.auth.jpa.schema.placeholders.*. */
        @Bean
        @ConditionalOnMissingBean(TskSqlSchemaPlaceholders.class)
        public TskSqlSchemaPlaceholders tskSqlSchemaPlaceholders(Environment environment) {
            return new TskVendorSqlSchemaPlaceholders(Binder.get(environment)
                    .bind("tsk.auth.jpa.schema.placeholders", Bindable.mapOf(String.class, String.class)).orElse(Map.of()));
        }

        @Bean
        @ConditionalOnMissingBean(name = "tskAuthFlyway")
        public Flyway tskAuthFlyway(DataSource dataSource, TskSqlSchemaPlaceholders placeholders) {
            Flyway flyway = Flyway.configure()
                    .dataSource(dataSource)
                    .locations("classpath:db/tsk-auth/migration")
                    .placeholders(placeholders.placeholders(dataSource))
                    .table("flyway_schema_history_auth")
                    // Optional modules (audit, notifications) bring their own numbered migrations. One added to an application
                    // later has a lower number than ones already applied; without this Flyway would refuse to start.
                    .outOfOrder(true)
                    // Baseline at 0, not Flyway's default 1. If anything created a table in the schema before this
                    // ran, the schema is not empty and Flyway must baseline; at version 1 it would treat this
                    // module's own V1 as already applied, skip it, and then fail at V2.
                    .baselineOnMigrate(true)
                    .baselineVersion("0")
                    .load();
            flyway.repair();
            flyway.migrate();
            return flyway;
        }

        @Bean
        static EntityManagerFactoryDependsOnPostProcessor tskAuthFlywayDependsOn() {
            return new EntityManagerFactoryDependsOnPostProcessor("tskAuthFlyway");
        }
    }
}
