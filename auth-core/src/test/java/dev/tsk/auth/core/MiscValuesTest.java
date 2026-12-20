package dev.tsk.auth.core;

import dev.tsk.auth.core.api.AccountAccess;
import dev.tsk.auth.core.api.ApiPaths;
import dev.tsk.auth.core.audit.AuditCaller;
import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.audit.AuditDetail;
import dev.tsk.auth.core.id.IdSpecs;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.password.PasswordPolicy;
import dev.tsk.auth.core.password.PasswordPolicyException;
import dev.tsk.auth.core.password.PasswordViolation;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.IdGenerator;
import dev.tsk.auth.core.port.Stub;
import dev.tsk.auth.core.provider.MfaProvider;
import dev.tsk.auth.core.util.SecureTokens;
import dev.tsk.auth.core.util.UsernamePolicy;
import org.junit.jupiter.api.Test;

import java.security.Principal;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Small rules that the rest of the library relies on. */
class MiscValuesTest {

    @Test
    void onlyTheAccountOwnerReachesTheirOwnPath() {
        Principal u1 = () -> "u1";
        assertThat(AccountAccess.check("u1", u1)).isEqualTo(AccountAccess.Decision.ALLOWED);
        assertThat(AccountAccess.check("u2", u1)).isEqualTo(AccountAccess.Decision.FORBIDDEN);
        assertThat(AccountAccess.check(null, u1)).isEqualTo(AccountAccess.Decision.FORBIDDEN);
        assertThat(AccountAccess.check("u1", null)).isEqualTo(AccountAccess.Decision.UNAUTHENTICATED);
        assertThat(AccountAccess.check("u1", () -> null)).isEqualTo(AccountAccess.Decision.UNAUTHENTICATED);
    }

    @Test
    void theApiBasePathIsCheckedAndJoined() {
        ApiPaths paths = ApiPaths.of(" /v2/auth ");
        assertThat(paths.base()).isEqualTo("/v2/auth");
        assertThat(paths.path("/login")).isEqualTo("/v2/auth/login");
        assertThat(paths.all()).isEqualTo("/v2/auth/**");
        assertThat(ApiPaths.of("/").path("/login")).isEqualTo("/login");
        assertThat(ApiPaths.defaults().base()).isEqualTo(ApiPaths.of(" ").base());
        for (String bad : List.of("v1", "/v1/", "/v 1", "/v1?x", "/a/../b", "/v1/*")) {
            assertThatThrownBy(() -> ApiPaths.of(bad)).as(bad).hasMessageContaining("absolute path");
        }
    }

    @Test
    void passwordPoliciesRaiseTheirFirstViolation() {
        PasswordViolation shortOne = new PasswordViolation(PasswordViolation.TOO_SHORT, "Too short");
        PasswordPolicy policy = Stub.of(PasswordPolicy.class)
                .on("check", a -> "ok-password".equals(a[0]) ? List.of() : List.of(shortOne))
                .build();
        assertThat(policy.check("x")).containsExactly(shortOne);
        policy.enforce("ok-password", List.of());
        assertThatThrownBy(() -> policy.enforce("x", List.of("me")))
                .isInstanceOf(PasswordPolicyException.class).hasMessage("Too short")
                .satisfies(e -> assertThat(((PasswordPolicyException) e).getViolations()).containsExactly(shortOne));
        assertThat(new PasswordPolicyException(List.of())).hasMessage("Password is not acceptable");
    }

    @Test
    void auditDetailsAndCallersCarryWhatTheyAreGiven() {
        AuditDetail d = AuditDetail.of("admin", "user", "u1", new AuditChange("role", "user", "admin"));
        assertThat(d.changes()).singleElement().extracting(AuditChange::to).isEqualTo("admin");
        assertThat(new AuditDetail("a", null, null, null, null, null, null).changes()).isEmpty();
        assertThat(AuditCaller.NONE.actorId()).isNull();
        AuthEvent event = AuthEvent.of(EventType.LOGIN_SUCCESS, "u1", "password", "ip", "dev", true, null);
        assertThat(event.metadata()).isEmpty();
        assertThat(event.withDetail(d).detail()).isSameAs(d);
        assertThat(AuthEvent.of(EventType.LOGIN_SUCCESS, "u1", "password", "ip", "dev", true).detail()).isNull();
    }

    @Test
    void usernamesTokensAndIds() {
        assertThat(UsernamePolicy.isValid("tushar_k.2")).isTrue();
        assertThat(UsernamePolicy.isValid("ab")).isFalse();
        assertThat(UsernamePolicy.isValid("has space")).isFalse();
        assertThat(UsernamePolicy.isValid(null)).isFalse();
        assertThat(SecureTokens.newDigits(6)).matches("\\d{6}");
        assertThat(SecureTokens.newToken()).hasSize(43).isNotEqualTo(SecureTokens.newToken());

        IdGenerator fixed = spec -> spec.prefix() + "123";
        assertThat(fixed.generate("XY")).isEqualTo("XY123");
        assertThat(fixed.createdAt(IdSpecs.EVENT, "EV1")).isEmpty();
        assertThat(List.of(IdSpecs.REQUEST, IdSpecs.TOTP_SETUP, IdSpecs.EVENT, IdSpecs.RELATIONSHIP, IdSpecs.POLICY,
                IdSpecs.POLICY_KEY, IdSpecs.POLICY_AUDIT, IdSpecs.KEY_ROTATION, IdSpecs.SUBSCRIPTION_HISTORY))
                .extracting(s -> s.prefix()).doesNotHaveDuplicates();
    }

    @Test
    void anMfaProviderSendsNothingUnlessItSaysSo() {
        MfaProvider provider = Stub.of(MfaProvider.class).build();
        assertThat(provider.sendsMessages()).isFalse();
        assertThat(provider.issueChallenge(new BaseUser(), new Factor(), "S1")).isEqualTo(Map.of());
    }
}
