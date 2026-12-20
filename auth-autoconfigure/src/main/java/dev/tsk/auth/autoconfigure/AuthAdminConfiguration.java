package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.controller.AdminUserApi;
import dev.tsk.auth.autoconfigure.controller.TskAdminUserController;
import dev.tsk.auth.autoconfigure.controller.TskPolicyAdminController;
import dev.tsk.auth.autoconfigure.controller.TskResourceDiscoveryController;
import dev.tsk.auth.autoconfigure.controller.TskSigningKeyAdminController;
import dev.tsk.auth.autoconfigure.controller.PolicyAdminApi;
import dev.tsk.auth.autoconfigure.controller.ResourceDiscoveryApi;
import dev.tsk.auth.autoconfigure.controller.SigningKeyAdminApi;
import dev.tsk.auth.autoconfigure.bootstrap.OwnerBootstrap;
import dev.tsk.auth.autoconfigure.crypto.KeyGenerationService;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.port.*;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.core.port.CredentialStore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Part of {@link AuthAutoConfiguration}: Admin endpoints (users, resources, signing keys, policies) and the first-owner bootstrap. */
@Configuration(proxyBeanMethods = false)
class AuthAdminConfiguration {

    // ── Admin user-management controller + first-owner bootstrap ──────────────
    // Both require the ReBAC stores, so they activate only when an adapter supplies them.

    @Bean
    @ConditionalOnMissingBean(AdminUserApi.class)
    @ConditionalOnBean({dev.tsk.auth.core.authz.rebac.RelationshipPort.class,
            dev.tsk.auth.core.authz.rbac.RolePermissionPort.class})
    public TskAdminUserController tskAdminUserController(UserStore userStore,
                                                     dev.tsk.auth.core.authz.rebac.RelationshipPort relationshipPort,
                                                     dev.tsk.auth.core.authz.rbac.RolePermissionPort rolePermissionPort,
                                                     SessionStore sessionStore,
                                                     dev.tsk.auth.core.authz.engine.PolicyEngine policyEngine,
                                                     dev.tsk.auth.core.authz.engine.DelegationGuard delegationGuard,
                                                     AuthEventPublisher eventPublisher,
                                                     dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy tokenCutoff,
                                                     dev.tsk.auth.core.account.SignInMethods signInMethods,
                                                     dev.tsk.auth.autoconfigure.user.UserFieldBinder userFieldBinder,
                                                     org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.lock.AccountLock> accountLock) {
        TskAdminUserController controller = new TskAdminUserController(userStore, relationshipPort, rolePermissionPort,
                sessionStore, policyEngine, delegationGuard, eventPublisher, signInMethods);
        controller.setTokenCutoffPolicy(tokenCutoff);
        controller.setUserFieldBinder(userFieldBinder);
        controller.setAccountLock(accountLock.getIfAvailable());
        return controller;
    }

    @Bean
    @ConditionalOnMissingBean(ResourceDiscoveryApi.class)
    @ConditionalOnBean({dev.tsk.auth.core.authz.rebac.RelationshipPort.class,
            dev.tsk.auth.core.authz.resource.ResourceRegistry.class,
            dev.tsk.auth.core.authz.resource.ResourceProviderRegistry.class})
    public TskResourceDiscoveryController tskResourceDiscoveryController(
            dev.tsk.auth.core.authz.resource.ResourceRegistry resourceRegistry,
            dev.tsk.auth.core.authz.resource.ResourceProviderRegistry resourceProviderRegistry,
            dev.tsk.auth.core.authz.rebac.RelationshipPort relationshipPort,
            dev.tsk.auth.core.authz.rebac.ScopeHierarchyPort scopeHierarchyPort) {
        return new TskResourceDiscoveryController(resourceRegistry, resourceProviderRegistry, relationshipPort, scopeHierarchyPort);
    }

    /**
     * Manual signing-key rotation. Requires the ReBAC stores, not because rotation itself needs
     * them, but because the endpoint's whole safety story does: {@code @Authorize("system:config")}
     * decides who may call it and the same permission decides which admins get notified afterwards.
     * Without those ports there is no way to answer either question, so the endpoint stays absent
     * rather than existing in a state where it could not be gated or announced.
     */
    @Bean
    @ConditionalOnMissingBean(SigningKeyAdminApi.class)
    @ConditionalOnBean({dev.tsk.auth.core.authz.rebac.RelationshipPort.class,
            dev.tsk.auth.core.authz.rbac.RolePermissionPort.class})
    public TskSigningKeyAdminController tskSigningKeyAdminController(
            KeyGenerationService keyService,
            AuthEventPublisher eventPublisher,
            dev.tsk.auth.core.authz.rebac.RelationshipPort relationshipPort,
            dev.tsk.auth.core.authz.rbac.RolePermissionPort rolePermissionPort,
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.port.NotificationPort> notificationPort,
            ClientIpExtractor ipExtractor) {
        return new TskSigningKeyAdminController(keyService, eventPublisher, relationshipPort,
                rolePermissionPort, notificationPort.getIfAvailable(), ipExtractor);
    }

    @Bean
    @ConditionalOnMissingBean(PolicyAdminApi.class)
    @ConditionalOnBean({dev.tsk.auth.core.authz.PolicyPort.class,
            dev.tsk.auth.core.authz.engine.PolicySimulator.class})
    public TskPolicyAdminController tskPolicyAdminController(
            dev.tsk.auth.core.authz.PolicyPort policyPort,
            dev.tsk.auth.core.authz.engine.PolicySimulator policySimulator,
            dev.tsk.auth.core.authz.abac.ConditionRegistry conditionRegistry,
            AuthEventPublisher eventPublisher) {
        return new TskPolicyAdminController(policyPort, policySimulator, conditionRegistry, eventPublisher);
    }

    @Bean
    @ConditionalOnProperty(prefix = "tsk.auth.security", name = "enabled",
            havingValue = "true", matchIfMissing = true)
    @ConditionalOnBean(dev.tsk.auth.core.authz.rebac.RelationshipPort.class)
    public OwnerBootstrap ownerBootstrap(UserStore userStore,
                                         CredentialStore credentialStore,
                                         dev.tsk.auth.core.authz.rebac.RelationshipPort relationshipPort,
                                         IdAssigner ids,
                                         UserType userType,
                                         AuthProperties props,
                                         org.springframework.security.crypto.password.PasswordEncoder passwordEncoder) {
        return new OwnerBootstrap(userStore, credentialStore, relationshipPort,
                ids, userType, props, passwordEncoder);
    }
}
