package dev.tsk.auth.core.authz.resource;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ResourceDescriptorTest {

    static class Entity { private Object id; Entity(Object id) { this.id = id; } }
    static class Child extends Entity { Child(Object id) { super(id); } }

    @Test
    void readsTheIdFieldEvenFromASuperclass() {
        ResourceDescriptor d = new ResourceDescriptor("doc", Child.class, "id");
        assertThat(d.readId(new Child(42))).isEqualTo("42");
        assertThat(d.readId(new Child(null))).isNull();
        assertThatThrownBy(() -> new ResourceDescriptor("doc", Child.class, "missing").readId(new Child(1)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("missing");
    }

    @Test
    void withoutDeclaredActionsEverythingInheritsOtherwiseOnlyTheListedOnes() {
        assertThat(new ResourceDescriptor("doc", Entity.class, "id").isActionInheritable("delete")).isTrue();
        ResourceDescriptor secret = new ResourceDescriptor("secret", Entity.class, "id", List.of("read", "rotate"),
                " ", Set.of("read"), null);
        assertThat(secret.parentType()).isNull();
        assertThat(secret.abacAttributes()).isEmpty();
        assertThat(secret.isActionInheritable("read")).isTrue();
        assertThat(secret.isActionInheritable("rotate")).isFalse();
        ResourceDescriptor all = new ResourceDescriptor("folder", Entity.class, "id", List.of("read"), "org",
                Set.of("*"), List.of("owner"));
        assertThat(all.isActionInheritable("anything")).isTrue();
        assertThat(all.parentType()).isEqualTo("org");
        ResourceDescriptor bare = new ResourceDescriptor("x", Entity.class, "id", null, null, null, null);
        assertThat(bare.actions()).isEmpty();
        assertThat(bare.inheritableActions()).isEmpty();
    }

    @Test
    void requiresTypeClassAndIdField() {
        assertThatThrownBy(() -> new ResourceDescriptor(null, Entity.class, "id")).hasMessageContaining("resourceType");
        assertThatThrownBy(() -> new ResourceDescriptor(" ", Entity.class, "id")).hasMessageContaining("resourceType");
        assertThatThrownBy(() -> new ResourceDescriptor("doc", null, "id")).hasMessageContaining("entityClass");
        assertThatThrownBy(() -> new ResourceDescriptor("doc", Entity.class, null)).hasMessageContaining("idFieldName");
        assertThatThrownBy(() -> new ResourceDescriptor("doc", Entity.class, "")).hasMessageContaining("idFieldName");
    }
}
