package dev.tsk.auth.spring;

import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.abac.AttributeSource;
import dev.tsk.auth.core.authz.abac.ConditionRegistry;
import dev.tsk.auth.core.authz.abac.NoOpAttributeSource;
import dev.tsk.auth.core.authz.engine.AuthorizationRule;
import dev.tsk.auth.core.authz.engine.TskPolicyEngine;
import dev.tsk.auth.core.authz.engine.DelegationGuard;
import dev.tsk.auth.core.authz.engine.PolicyEngine;
import dev.tsk.auth.core.authz.engine.PolicySimulator;
import dev.tsk.auth.core.authz.engine.rule.AbacConditionRule;
import dev.tsk.auth.core.authz.engine.rule.RbacRoleGrantRule;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.NoOpScopeHierarchyPort;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ScopeHierarchyPort;
import dev.tsk.auth.core.authz.resource.TskResourceProviderRegistry;
import dev.tsk.auth.core.authz.resource.TskResourceRegistry;
import dev.tsk.auth.core.authz.resource.ResourceProvider;
import dev.tsk.auth.core.authz.resource.ResourceProviderRegistry;
import dev.tsk.auth.core.authz.resource.ResourceRegistry;
import dev.tsk.auth.spring.authorize.AuthorizeAdvisor;
import dev.tsk.auth.spring.authorize.AuthorizeAspect;
import dev.tsk.auth.spring.authorize.AuthorizeUsageValidator;
import dev.tsk.auth.spring.resource.AuthResourceProperties;
import dev.tsk.auth.spring.resource.AuthResourceScanner;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.EnableAspectJAutoProxy;
import org.springframework.context.annotation.Role;
import org.springframework.core.env.Environment;

import java.util.List;

/**
 * Wires the RBAC+ReBAC+ABAC policy engine's Spring-specific pieces: {@code @AuthResource}
 * discovery, the default rule-chain {@link PolicyEngine}, and the {@code @Authorize} advisor.
 *
 * The pipeline shape itself is not configurable — there is deliberately no
 * {@code rbac.enabled}/{@code rebac.enabled}/{@code abac.enabled} property that could let a
 * consuming app silently disable one layer; the rule chain wired here always runs RBAC+ReBAC
 * (combined, {@link RbacRoleGrantRule}) then ABAC ({@link AbacConditionRule}) before the engine's
 * own fail-closed final permission check.
 *
 * {@link RolePermissionPort}/{@link RelationshipPort}/{@link PolicyPort} have no default here —
 * they come from a persistence adapter (e.g. auth-adapter-jpa). There is no safe default
 * authorization decision without real storage behind it, but an app that pulls in
 * auth-spring-boot-starter without a full RBAC persistence adapter must still boot cleanly (e.g.
 * an app only using auth-adapter-mongo, or one that never uses {@code @Authorize} at all). So the
 * rule-chain/{@link PolicyEngine}/{@link DelegationGuard}/{@link PolicySimulator} beans that
 * require the three ports are gated with {@link ConditionalOnBean} and simply don't get created
 * when a port is missing; {@link #unconfiguredPolicyEngine()} then registers a fail-closed
 * {@link PolicyEngine} so that {@link AuthorizeAspect} always has something to wire against — any
 * {@code @Authorize} usage on such an app is denied loudly at call time (see
 * {@link UnconfiguredPolicyEngine}) instead of crashing the whole context at startup or, worse,
 * silently running unguarded because no aspect was ever registered.
 *
 * Ordering is declared explicitly (soft {@code afterName} references — no compile dependency on the
 * adapter modules) because {@link ConditionalOnBean} is evaluated against the bean definitions
 * registered SO FAR: if this class were processed before the adapter that supplies
 * {@link RelationshipPort}/{@link RolePermissionPort}/{@link PolicyPort}, the conditions would all
 * miss and the app would silently fall back to {@link #unconfiguredPolicyEngine()}, denying every
 * {@code @Authorize} call. Without these declarations it happened to work only because Spring Boot
 * breaks ties alphabetically by class name and {@code dev.tsk.auth.adapter.jpa…} sorts before
 * {@code dev.tsk.auth.spring…} — a rename away from a total authorization outage.
 */
@AutoConfiguration(afterName = {
        "dev.tsk.auth.adapter.jpa.JpaAdapterAutoConfiguration",
        "dev.tsk.auth.adapter.mongo.MongoAdapterAutoConfiguration",
        "dev.tsk.auth.cache.AuthCacheAutoConfiguration"
})
@EnableConfigurationProperties(AuthResourceProperties.class)
@EnableAspectJAutoProxy(proxyTargetClass = true)
public class AuthSpringAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(ResourceRegistry.class)
    public ResourceRegistry resourceRegistry() {
        return new TskResourceRegistry();
    }

    @Bean
    @ConditionalOnMissingBean(AuthResourceScanner.class)
    public AuthResourceScanner authResourceScanner(ResourceRegistry registry, AuthResourceProperties properties) {
        return new AuthResourceScanner(registry, properties);
    }

    @Bean
    @ConditionalOnMissingBean(ScopeHierarchyPort.class)
    public ScopeHierarchyPort scopeHierarchyPort() {
        return new NoOpScopeHierarchyPort();
    }

    @Bean
    @ConditionalOnMissingBean(AttributeSource.class)
    public AttributeSource attributeSource() {
        return new NoOpAttributeSource();
    }

    @Bean
    @ConditionalOnMissingBean(ConditionRegistry.class)
    public ConditionRegistry conditionRegistry() {
        return new ConditionRegistry();
    }

    @Bean
    @ConditionalOnBean({RelationshipPort.class, RolePermissionPort.class, PolicyPort.class})
    @ConditionalOnMissingBean(name = "tskAuthorizationRules")
    public List<AuthorizationRule> tskAuthorizationRules(
            RelationshipPort relationshipPort,
            ScopeHierarchyPort scopeHierarchyPort,
            RolePermissionPort rolePermissionPort,
            PolicyPort policyPort,
            AttributeSource attributeSource,
            ConditionRegistry conditionRegistry,
            ResourceRegistry resourceRegistry) {
        return List.of(
                new RbacRoleGrantRule(relationshipPort, scopeHierarchyPort, rolePermissionPort, resourceRegistry),
                new AbacConditionRule(policyPort, attributeSource, conditionRegistry)
        );
    }

    @Bean
    @ConditionalOnMissingBean(ResourceProviderRegistry.class)
    public ResourceProviderRegistry resourceProviderRegistry(List<ResourceProvider> resourceProviders) {
        return new TskResourceProviderRegistry(resourceProviders);
    }

    @Bean
    @ConditionalOnBean(name = "tskAuthorizationRules")
    @ConditionalOnMissingBean(PolicyEngine.class)
    public PolicyEngine policyEngine(List<AuthorizationRule> tskAuthorizationRules) {
        return new TskPolicyEngine(tskAuthorizationRules);
    }

    /**
     * Fallback registered only when the real {@link #policyEngine} bean above didn't fire (a
     * required port is missing). Guarantees {@link AuthorizeAspect} always has a {@link PolicyEngine}
     * to depend on, so the aspect itself never needs to be made conditional — see the class javadoc.
     */
    @Bean
    @ConditionalOnMissingBean(PolicyEngine.class)
    public PolicyEngine unconfiguredPolicyEngine() {
        return new UnconfiguredPolicyEngine();
    }

    @Bean
    @ConditionalOnMissingBean(AuthorizeAspect.class)
    public AuthorizeAspect authorizeAspect(PolicyEngine policyEngine) {
        return new AuthorizeAspect(policyEngine);
    }

    /**
     * Applies {@link AuthorizeAspect} to methods annotated directly or through an interface, ahead of transaction and
     * cache advice. Static, and the interceptor is resolved lazily, so creating the advisor pulls nothing in early.
     */
    @Bean
    @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
    @ConditionalOnMissingBean(AuthorizeAdvisor.class)
    public static AuthorizeAdvisor authorizeAdvisor(ObjectProvider<AuthorizeAspect> authorizeAspect, Environment env) {
        AuthorizeAdvisor advisor = new AuthorizeAdvisor(authorizeAspect);
        advisor.setOrder(env.getProperty("tsk.auth.authorize.order", Integer.class, AuthorizeAdvisor.DEFAULT_ORDER));
        return advisor;
    }

    /**
     * Refuses to start when {@code @Authorize} is on a private, final or static bean method, which no proxy can enforce.
     * {@code tsk.auth.authorize.strict=false} turns the failure into a warning.
     */
    @Bean
    @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
    @ConditionalOnMissingBean(AuthorizeUsageValidator.class)
    public static AuthorizeUsageValidator authorizeUsageValidator(Environment env) {
        return new AuthorizeUsageValidator(env.getProperty("tsk.auth.authorize.strict", Boolean.class, true));
    }

    @Bean
    @ConditionalOnBean({RelationshipPort.class, RolePermissionPort.class, PolicyPort.class})
    @ConditionalOnMissingBean(DelegationGuard.class)
    public DelegationGuard delegationGuard(PolicyEngine policyEngine, RolePermissionPort rolePermissionPort) {
        return new DelegationGuard(policyEngine, rolePermissionPort);
    }

    @Bean
    @ConditionalOnBean({RelationshipPort.class, RolePermissionPort.class, PolicyPort.class})
    @ConditionalOnMissingBean(PolicySimulator.class)
    public PolicySimulator policySimulator(RelationshipPort relationshipPort,
                                            ScopeHierarchyPort scopeHierarchyPort,
                                            RolePermissionPort rolePermissionPort,
                                            ResourceRegistry resourceRegistry,
                                            PolicyPort policyPort,
                                            AttributeSource attributeSource,
                                            ConditionRegistry conditionRegistry) {
        return new PolicySimulator(relationshipPort, scopeHierarchyPort, rolePermissionPort,
                resourceRegistry, policyPort, attributeSource, conditionRegistry);
    }
}
