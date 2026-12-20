package dev.tsk.auth.spring;

import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.engine.AuthorizationContext;
import dev.tsk.auth.core.authz.engine.DelegationGuard;
import dev.tsk.auth.core.authz.engine.PolicyEngine;
import dev.tsk.auth.core.authz.engine.PolicySimulator;
import dev.tsk.auth.core.authz.engine.TskPolicyEngine;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/** With the authorization ports the full engine is wired; without them every @Authorize check is refused, by design. */
class AuthSpringWiringTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AuthSpringAutoConfiguration.class));

    @Test
    void withThePortsTheRealEngineGuardAndSimulatorComeUp() {
        runner.withBean(RelationshipPort.class, () -> mock(RelationshipPort.class))
                .withBean(RolePermissionPort.class, () -> mock(RolePermissionPort.class))
                .withBean(PolicyPort.class, () -> mock(PolicyPort.class))
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(PolicyEngine.class)).isInstanceOf(TskPolicyEngine.class);
                    assertThat(ctx).hasSingleBean(DelegationGuard.class).hasSingleBean(PolicySimulator.class);
                });
    }

    @Test
    void withoutThePortsEveryCheckIsRefusedWithAClearReason() {
        runner.run(ctx -> {
            PolicyEngine engine = ctx.getBean(PolicyEngine.class);
            assertThat(engine).isInstanceOf(UnconfiguredPolicyEngine.class);
            var decision = engine.authorize(AuthorizationContext.builder().principal(PrincipalRef.user("u1"))
                    .permission(Permission.parse("doc:read")).build());
            assertThat(decision.allowed()).isFalse();
            assertThat(decision.reasonCode()).isEqualTo(UnconfiguredPolicyEngine.POLICY_ENGINE_NOT_CONFIGURED);
            assertThat(ctx).doesNotHaveBean(DelegationGuard.class);
        });
    }
}
