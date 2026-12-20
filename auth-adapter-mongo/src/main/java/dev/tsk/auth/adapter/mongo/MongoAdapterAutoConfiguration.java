package dev.tsk.auth.adapter.mongo;

import java.util.List;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.adapter.mongo.entity.TskMongoUser;
import dev.tsk.auth.adapter.mongo.entity.MongoAuthNotification;
import dev.tsk.auth.adapter.mongo.repository.MongoNotificationRepository;
import dev.tsk.auth.adapter.mongo.schema.MongoAuthSchemaInitializer;
import dev.tsk.auth.adapter.mongo.store.GenericMongoUserStore;
import dev.tsk.auth.adapter.mongo.store.MongoApiKeyStore;
import dev.tsk.auth.adapter.mongo.store.MongoFactorStore;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.adapter.mongo.store.MongoAuthStateStore;
import dev.tsk.auth.adapter.mongo.store.MongoCredentialStore;
import dev.tsk.auth.adapter.mongo.store.MongoEmailVerificationStore;
import dev.tsk.auth.core.port.EmailVerificationStore;
import dev.tsk.auth.adapter.mongo.store.MongoEmailTemplateStore;
import dev.tsk.auth.adapter.mongo.store.MongoTokenCutoffStore;
import dev.tsk.auth.adapter.mongo.store.MongoNotificationPreferenceStore;
import dev.tsk.auth.adapter.mongo.store.MongoNotificationStore;
import dev.tsk.auth.core.port.EmailTemplateStore;
import dev.tsk.auth.core.port.TokenCutoffStore;
import dev.tsk.auth.core.port.NotificationPreferenceStore;
import dev.tsk.auth.adapter.mongo.store.MongoOAuth2ClientStore;
import dev.tsk.auth.adapter.mongo.store.MongoPolicyStore;
import dev.tsk.auth.adapter.mongo.store.MongoRelationshipStore;
import dev.tsk.auth.adapter.mongo.store.MongoRolePermissionStore;
import dev.tsk.auth.adapter.mongo.store.MongoSessionStore;
import dev.tsk.auth.adapter.mongo.store.MongoSigningKeyStore;
import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.ApiKeyStore;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.NotificationPort;
import dev.tsk.auth.core.port.OAuth2ClientStore;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.SigningKeyStore;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.core.user.UserTypes;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.port.UserStore;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.data.mongodb.autoconfigure.DataMongoAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.DependsOn;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;

/**
 * MongoDB implementations of every auth persistence port — the NoSQL counterpart to
 * auth-adapter-jpa. Add this module (with spring-boot-starter-data-mongodb) instead of the JPA
 * adapter when your database is MongoDB.
 *
 * Activates whenever MongoTemplate is on the classpath. JpaAdapterAutoConfiguration and
 * NotificationsAutoConfiguration both carry
 * @ConditionalOnMissingClass("org.springframework.data.mongodb.core.MongoTemplate") guards, so
 * having Mongo on the classpath automatically backs the JPA-backed beans off in favor of these — no
 * manual wiring. Every bean is @ConditionalOnMissingBean, so any of them can be replaced.
 *
 * Registers:
 *  - UserStore / UserType → GenericMongoUserStore (any BaseUser subclass; default TskMongoUser)
 *  - CredentialStore, SessionStore, SigningKeyStore, EmailVerificationStore (for auth-email)
 *  - ApiKeyStore / OAuth2ClientStore (only when the matching m2m property is enabled, like JPA)
 *  - RolePermissionPort, RelationshipPort, PolicyPort (RBAC + ReBAC + ABAC storage)
 *  - AuthStateStore → MongoAuthStateStore (unless Redis is on the classpath — Redis keeps priority)
 *  - NotificationPort → MongoNotificationStore
 *  - MongoAuthSchemaInitializer: indexes + one-time built-in role seed (the Flyway equivalent)
 *
 * Repositories and documents are discovered through MongoScanAutoConfiguration (an auto-configuration
 * package, not @EnableMongoRepositories, so the application's own repositories are not hidden).
 *
 * Ordering: runs after Spring Boot's Mongo auto-config (so MongoTemplate exists) and before
 * AuthAutoConfiguration, whose AuthStateStore selection is @ConditionalOnMissingBean and must see
 * the Mongo store already registered, or it would fall through to the in-memory store.
 */
@org.springframework.context.annotation.Import({MongoEmailOutboxConfiguration.class, MongoSubscriptionConfiguration.class,
        MongoPaymentsConfiguration.class, TskMongoCompatibilityConfiguration.class})
@AutoConfiguration(
        after = DataMongoAutoConfiguration.class,
        beforeName = {"dev.tsk.auth.autoconfigure.AuthAutoConfiguration", "dev.tsk.email.autoconfigure.TskEmailAutoConfiguration"})
@ConditionalOnClass(MongoTemplate.class)
@EnableConfigurationProperties(MongoAdapterProperties.class)
public class MongoAdapterAutoConfiguration {

    private static final String SCHEMA_BEAN = "tskAuthMongoSchema";

    // ── Schema (indexes + seed) ───────────────────────────────────────────────

    @Bean(name = SCHEMA_BEAN, initMethod = "initialize")
    @ConditionalOnMissingBean(name = SCHEMA_BEAN)
    public MongoAuthSchemaInitializer tskAuthMongoSchema(MongoTemplate mongoTemplate, MongoAdapterProperties props, UserType userType,
                                                         dev.tsk.auth.adapter.mongo.compat.TskMongoCompatibility compatibility) {
        return new MongoAuthSchemaInitializer(mongoTemplate, userType.type(),
                props.isCreateIndexes(), props.isSeedBuiltInRoles(), compatibility);
    }

    // ── Users ─────────────────────────────────────────────────────────────────

    /**
     * The application's user class: the one {@code @Document} that extends {@link BaseUser}, or the default one. Nothing
     * to configure unless several do ({@code tsk.auth.user.type} then names the one to use).
     */
    @Bean
    @ConditionalOnMissingBean(UserType.class)
    @SuppressWarnings("unchecked")
    public UserType mongoUserType(MongoTemplate mongoTemplate, org.springframework.core.env.Environment env) {
        List<Class<? extends BaseUser>> candidates = new java.util.ArrayList<>();
        for (var entity : mongoTemplate.getConverter().getMappingContext().getPersistentEntities()) {
            Class<?> c = entity.getType();
            if (BaseUser.class.isAssignableFrom(c) && !java.lang.reflect.Modifier.isAbstract(c.getModifiers())) {
                candidates.add((Class<? extends BaseUser>) c);
            }
        }
        return new UserType(UserTypes.choose(candidates, TskMongoUser.class, env.getProperty(UserTypes.PROPERTY)));
    }

    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(UserStore.class)
    public UserStore mongoUserStore(MongoTemplate mongoTemplate, UserType userType, IdAssigner ids,
                                    dev.tsk.auth.adapter.mongo.compat.TskMongoCompatibility compatibility) {
        return new GenericMongoUserStore(mongoTemplate, userType.type(), ids, compatibility);
    }

    // ── Core auth stores ──────────────────────────────────────────────────────

    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(CredentialStore.class)
    public CredentialStore mongoCredentialStore(MongoTemplate mongoTemplate) {
        return new MongoCredentialStore(mongoTemplate);
    }

    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(SessionStore.class)
    public SessionStore mongoSessionStore(MongoTemplate mongoTemplate) {
        return new MongoSessionStore(mongoTemplate);
    }

    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(SigningKeyStore.class)
    public SigningKeyStore mongoSigningKeyStore(MongoTemplate mongoTemplate) {
        return new MongoSigningKeyStore(mongoTemplate);
    }

    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(ApiKeyStore.class)
    @ConditionalOnProperty(prefix = "tsk.auth.providers.m2m", name = "api-keys-enabled", havingValue = "true")
    public ApiKeyStore mongoApiKeyStore(MongoTemplate mongoTemplate) {
        return new MongoApiKeyStore(mongoTemplate);
    }

    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(FactorStore.class)
    public FactorStore mongoFactorStore(MongoTemplate mongoTemplate) {
        return new MongoFactorStore(mongoTemplate);
    }

    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(dev.tsk.auth.core.port.IdentityStore.class)
    public dev.tsk.auth.core.port.IdentityStore mongoIdentityStore(MongoTemplate mongoTemplate) {
        return new dev.tsk.auth.adapter.mongo.store.MongoIdentityStore(mongoTemplate);
    }

    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(OAuth2ClientStore.class)
    @ConditionalOnProperty(prefix = "tsk.auth.providers.m2m", name = "client-credentials-enabled", havingValue = "true")
    public OAuth2ClientStore mongoOAuth2ClientStore(MongoTemplate mongoTemplate) {
        return new MongoOAuth2ClientStore(mongoTemplate);
    }

    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(NotificationPreferenceStore.class)
    public NotificationPreferenceStore mongoNotificationPreferenceStore(MongoTemplate mongoTemplate) {
        return new MongoNotificationPreferenceStore(mongoTemplate);
    }

    /** The audit trail (see AuditAutoConfiguration in auth-autoconfigure); inserts and reads only. */
    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(dev.tsk.auth.core.port.AuditEventStore.class)
    public dev.tsk.auth.core.port.AuditEventStore mongoAuditEventStore(MongoTemplate mongoTemplate) {
        return new dev.tsk.auth.adapter.mongo.store.MongoAuditEventStore(mongoTemplate);
    }

    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(TokenCutoffStore.class)
    public TokenCutoffStore mongoTokenCutoffStore(MongoTemplate mongoTemplate) {
        return new MongoTokenCutoffStore(mongoTemplate);
    }

    /** Used only by the optional auth-mailer module (editable email templates). */
    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(EmailTemplateStore.class)
    public EmailTemplateStore mongoEmailTemplateStore(MongoTemplate mongoTemplate) {
        return new MongoEmailTemplateStore(mongoTemplate);
    }

    /** Used only by the optional auth-email module. */
    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(EmailVerificationStore.class)
    public EmailVerificationStore mongoEmailVerificationStore(MongoTemplate mongoTemplate) {
        return new MongoEmailVerificationStore(mongoTemplate);
    }

    // ── Authorization (RBAC + ReBAC + ABAC) ───────────────────────────────────

    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(RolePermissionPort.class)
    public RolePermissionPort mongoRolePermissionStore(MongoTemplate mongoTemplate) {
        return new MongoRolePermissionStore(mongoTemplate);
    }

    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(RelationshipPort.class)
    public RelationshipPort mongoRelationshipStore(MongoTemplate mongoTemplate) {
        return new MongoRelationshipStore(mongoTemplate);
    }

    @Bean
    @DependsOn(SCHEMA_BEAN)
    @ConditionalOnMissingBean(PolicyPort.class)
    public PolicyPort mongoPolicyStore(MongoTemplate mongoTemplate) {
        return new MongoPolicyStore(mongoTemplate);
    }

    // ── Notifications ─────────────────────────────────────────────────────────

    /**
     * Indexes (unique on eventId, for idempotency dedup; non-unique on userId, for the user
     * notification feed query) are created explicitly at startup rather than relying on Spring Data
     * MongoDB's auto-index-creation property (defaults to false in Spring Boot).
     */
    @Bean
    @ConditionalOnMissingBean(NotificationPort.class)
    public NotificationPort mongoNotificationStore(MongoNotificationRepository repo,
                                                   MongoTemplate mongoTemplate) {
        ensureNotificationIndexes(mongoTemplate);
        return new MongoNotificationStore(repo, mongoTemplate);
    }

    private void ensureNotificationIndexes(MongoTemplate mongoTemplate) {
        var indexOps = mongoTemplate.indexOps(MongoAuthNotification.class);
        indexOps.createIndex(new Index().on("eventId", Sort.Direction.ASC).unique());
        indexOps.createIndex(new Index().on("userId", Sort.Direction.ASC));
    }

    // ── Auth state ────────────────────────────────────────────────────────────

    /**
     * Isolated in a nested @Configuration, guarded to back off when Redis is on the classpath,
     * so the documented AuthStateStore priority (Redis > persistent DB > in-memory) still holds.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(ObjectMapper.class)
    @ConditionalOnMissingClass("org.springframework.data.redis.core.StringRedisTemplate")
    static class AuthStateConfig {

        @Bean
        @DependsOn(SCHEMA_BEAN)
        @ConditionalOnMissingBean(AuthStateStore.class)
        public AuthStateStore mongoAuthStateStore(MongoTemplate mongoTemplate, ObjectMapper objectMapper,
                                                  dev.tsk.auth.adapter.mongo.compat.TskMongoCompatibility compatibility) {
            return new MongoAuthStateStore(mongoTemplate, objectMapper, !compatibility.removesExpiredDocuments());
        }
    }
}
