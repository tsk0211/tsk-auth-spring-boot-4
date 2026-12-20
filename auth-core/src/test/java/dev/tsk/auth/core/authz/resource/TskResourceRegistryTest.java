package dev.tsk.auth.core.authz.resource;

import dev.tsk.auth.core.model.BaseUser;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TskResourceRegistryTest {

    static class AppUser extends BaseUser {
    }

    static class Project {
        private String id;
    }

    static class Widget {
        private String id;
    }

    @Test
    void userIsRegisteredOutOfTheBox() {
        ResourceRegistry registry = new TskResourceRegistry();

        // The library owns the user model, so an app that never subclasses BaseUser still has a
        // user resource type to grant relationships on and to discover through the resources API.
        assertThat(registry.byType(BuiltInResources.USER_TYPE)).isPresent();
        assertThat(registry.byType(BuiltInResources.USER_TYPE).get().entityClass()).isEqualTo(BaseUser.class);
        assertThat(registry.all()).extracting(ResourceDescriptor::resourceType).contains("user");
    }

    @Test
    void appDeclaredUserOverridesTheBuiltIn_withoutDuplicating() {
        ResourceRegistry registry = new TskResourceRegistry();

        registry.register(new ResourceDescriptor(BuiltInResources.USER_TYPE, AppUser.class, "id"));

        assertThat(registry.byType("user").get().entityClass()).isEqualTo(AppUser.class);
        assertThat(registry.all()).extracting(ResourceDescriptor::resourceType).containsOnlyOnce("user");
        assertThat(registry.all()).extracting(ResourceDescriptor::entityClass).doesNotContain(BaseUser.class);
    }

    @Test
    void twoClassesClaimingTheSameTypeFailFast() {
        ResourceRegistry registry = new TskResourceRegistry();
        registry.register(new ResourceDescriptor("thing", Project.class, "id"));

        // Used to be a silent last-write-wins decided by classpath scan order.
        assertThatThrownBy(() -> registry.register(new ResourceDescriptor("thing", Widget.class, "id")))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Duplicate @AuthResource type 'thing'")
                .hasMessageContaining(Project.class.getName())
                .hasMessageContaining(Widget.class.getName());
    }

    @Test
    void registeringTheSameClassTwiceIsIdempotent() {
        ResourceRegistry registry = new TskResourceRegistry();
        registry.register(new ResourceDescriptor("thing", Project.class, "id"));
        registry.register(new ResourceDescriptor("thing", Project.class, "id"));

        assertThat(registry.all()).extracting(ResourceDescriptor::resourceType).containsOnlyOnce("thing");
    }

    @Test
    void declaredAndBuiltInTypesBothAppearInAll() {
        ResourceRegistry registry = new TskResourceRegistry();
        registry.register(new ResourceDescriptor("project", Project.class, "id"));

        assertThat(registry.all()).extracting(ResourceDescriptor::resourceType)
                .containsExactlyInAnyOrder("user", "project");
    }

    @Test
    void builtInsCanBeOptedOutOfEntirely() {
        ResourceRegistry registry = new TskResourceRegistry(List.of());

        assertThat(registry.byType(BuiltInResources.USER_TYPE)).isEmpty();
        assertThat(registry.all()).isEmpty();
    }

    @Test
    void builtInUserDeclaresNoInheritedActions() {
        ResourceDescriptor user = BuiltInResources.user();

        // A user account is a root resource — nothing above it should be able to confer access to it.
        assertThat(user.actions()).contains("read", "delete", "role-assign");
        assertThat(user.isActionInheritable("read")).isFalse();
        assertThat(user.isActionInheritable("delete")).isFalse();
    }
}
