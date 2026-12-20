package dev.tsk.auth.core.authz;

import dev.tsk.auth.core.authz.abac.Attributes;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.Role;
import dev.tsk.auth.core.authz.rebac.NoOpScopeHierarchyPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.authz.resource.ResourceProvider;
import dev.tsk.auth.core.authz.resource.TskResourceProviderRegistry;
import dev.tsk.auth.core.port.Stub;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The checks the authorization value types make on what they are given. */
class AuthzValuesTest {

    private static final Permission READ = Permission.parse("doc:read");
    private static final PrincipalRef USER = PrincipalRef.of(PrincipalRef.USER_TYPE, "u1");
    private static final ResourceRef DOC = new ResourceRef("doc", "d1");

    @Test
    void aPolicyFillsItsDefaultsAndRejectsUnknownStatuses() {
        Policy p = new Policy("PL1", null, 0, null, READ, "editor", null);
        assertThat(p.policyKey()).isEqualTo("PL1");
        assertThat(p.version()).isEqualTo(1);
        assertThat(p.isActive()).isTrue();
        assertThat(p.isDraft()).isFalse();
        assertThat(p.conditionExpressions()).isEmpty();
        assertThat(new Policy("PL2", "key", 3, Policy.DRAFT, READ, null, List.of("x")).isDraft()).isTrue();
        assertThat(new Policy("PL3", READ, "r", List.of()).policyKey()).isEqualTo("PL3");
        assertThat(new Policy("PL4", " ", 1, null, READ, null, null).policyKey()).isEqualTo("PL4");

        assertThatThrownBy(() -> new Policy(null, READ, "r", null)).hasMessageContaining("id");
        assertThatThrownBy(() -> new Policy(" ", READ, "r", null)).hasMessageContaining("id");
        assertThatThrownBy(() -> new Policy("PL", null, "r", null)).hasMessageContaining("permission");
        assertThatThrownBy(() -> new Policy("PL", "k", 1, "LIVE", READ, null, null)).hasMessageContaining("LIVE");
    }

    @Test
    void aPolicyStoreWithoutLifecycleSaysSo() {
        PolicyPort port = Stub.of(PolicyPort.class).build();
        assertThatThrownBy(() -> port.createDraft("k", READ, "r", "true", "me")).hasMessageContaining("does not support");
        assertThatThrownBy(() -> port.findById("PL")).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> port.versionsFor("k")).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> port.publish("PL", "me")).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> port.disable("PL", "me")).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void relationshipsDefaultToActiveAllowAndRejectOtherValues() {
        Relationship r = new Relationship("RL1", USER, DOC, "editor", Instant.EPOCH, "admin", null, null);
        assertThat(r.effect()).isEqualTo(Relationship.EFFECT_ALLOW);
        assertThat(r.status()).isEqualTo(Relationship.STATUS_ACTIVE);
        assertThat(new Relationship("RL2", USER, DOC, "editor", null, null, Relationship.EFFECT_DENY,
                Relationship.STATUS_REVOKED).status()).isEqualTo("REVOKED");

        assertThatThrownBy(() -> new Relationship(null, USER, DOC, "r", null, null, null, null)).hasMessageContaining("id");
        assertThatThrownBy(() -> new Relationship(" ", USER, DOC, "r", null, null, null, null)).hasMessageContaining("id");
        assertThatThrownBy(() -> new Relationship("RL", null, DOC, "r", null, null, null, null)).hasMessageContaining("subject");
        assertThatThrownBy(() -> new Relationship("RL", USER, null, "r", null, null, null, null)).hasMessageContaining("resource");
        assertThatThrownBy(() -> new Relationship("RL", USER, DOC, null, null, null, null, null)).hasMessageContaining("role");
        assertThatThrownBy(() -> new Relationship("RL", USER, DOC, "", null, null, null, null)).hasMessageContaining("role");
        assertThatThrownBy(() -> new Relationship("RL", USER, DOC, "r", null, null, "MAYBE", null)).hasMessageContaining("MAYBE");
        assertThatThrownBy(() -> new Relationship("RL", USER, DOC, "r", null, null, null, "GONE")).hasMessageContaining("GONE");
    }

    @Test
    void refsAndRolesNeedEveryPart() {
        assertThatThrownBy(() -> PrincipalRef.of(null, "u")).hasMessageContaining("principalType");
        assertThatThrownBy(() -> PrincipalRef.of(" ", "u")).hasMessageContaining("principalType");
        assertThatThrownBy(() -> PrincipalRef.of("user", null)).hasMessageContaining("principalId");
        assertThatThrownBy(() -> PrincipalRef.of("user", "")).hasMessageContaining("principalId");
        assertThatThrownBy(() -> new ResourceRef(null, "d")).hasMessageContaining("resourceType");
        assertThatThrownBy(() -> new ResourceRef("", "d")).hasMessageContaining("resourceType");
        assertThatThrownBy(() -> new ResourceRef("doc", null)).hasMessageContaining("resourceId");
        assertThatThrownBy(() -> new ResourceRef("doc", " ")).hasMessageContaining("resourceId");
        assertThatThrownBy(() -> new Role(null)).hasMessageContaining("role name");
        assertThatThrownBy(() -> new Role(" ")).hasMessageContaining("role name");
        assertThat(new Role("admin").name()).isEqualTo("admin");
        assertThat(new NoOpScopeHierarchyPort().parentOf(DOC)).isEmpty();
    }

    @Test
    void anAllowGrantFallsBackButADenyNeedsAStoreThatSupportsIt() {
        Relationship granted = new Relationship("RL1", USER, DOC, "editor", null, "admin", null, null);
        RelationshipPort port = Stub.of(RelationshipPort.class).on("grant", a -> granted).build();
        assertThat(port.grant(USER, DOC, "editor", "admin", null)).isSameAs(granted);
        assertThat(port.grant(USER, DOC, "editor", "admin", Relationship.EFFECT_ALLOW)).isSameAs(granted);
        assertThatThrownBy(() -> port.grant(USER, DOC, "editor", "admin", Relationship.EFFECT_DENY))
                .isInstanceOf(UnsupportedOperationException.class).hasMessageContaining("DENY");
    }

    @Test
    void attributesReadValuesAsStringsAndBooleans() {
        assertThat(Attributes.of(null)).isSameAs(Attributes.empty());
        assertThat(Attributes.of(Map.of())).isSameAs(Attributes.empty());
        Map<String, Object> values = new HashMap<>();
        values.put("vip", true);
        values.put("beta", "TRUE");
        values.put("tier", 3);
        Attributes a = Attributes.of(values);
        assertThat(a.get("tier")).isEqualTo(3);
        assertThat(a.getString("tier")).isEqualTo("3");
        assertThat(a.getString("none")).isNull();
        assertThat(a.getBoolean("vip")).isTrue();
        assertThat(a.getBoolean("beta")).isTrue();
        assertThat(a.getBoolean("none")).isNull();
        assertThat(a.has("vip")).isTrue();
        assertThat(a.has("none")).isFalse();
        assertThat(a.asMap()).hasSize(3);
        assertThatThrownBy(() -> a.asMap().put("x", 1)).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void theFirstProviderForATypeWins() {
        ResourceProvider first = provider("doc", "first");
        TskResourceProviderRegistry registry = new TskResourceProviderRegistry(List.of(first, provider("doc", "second")));
        assertThat(registry.byType("doc")).containsSame(first);
        assertThat(registry.byType("invoice")).isEmpty();
        assertThat(first.search("").get(0).label()).isEqualTo("first");
    }

    private static ResourceProvider provider(String type, String label) {
        return Stub.of(ResourceProvider.class)
                .on("resourceType", a -> type)
                .on("search", a -> List.of(new ResourceProvider.DiscoveredResource("1", label)))
                .build();
    }
}
