package dev.tsk.auth.adapter.jpa;

import dev.tsk.auth.adapter.jpa.entity.TskJpaUser;
import dev.tsk.auth.adapter.jpa.entity.JpaBaseUser;
import dev.tsk.auth.core.user.UserType;
import jakarta.persistence.EntityManager;
import jakarta.persistence.metamodel.EntityType;
import jakarta.persistence.metamodel.Metamodel;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import java.util.LinkedHashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The JPA adapter finds the application's user class from the entity metamodel: the developer writes the class and
 * sets nothing. (The metamodel is stubbed so no custom entity has to join the shared test schema.)
 */
class JpaUserTypeDetectionTest {

    static class MyUser extends JpaBaseUser { String companyName; }
    static class OtherUser extends JpaBaseUser {}
    static class NotAUser {}

    private final JpaAdapterAutoConfiguration config = new JpaAdapterAutoConfiguration();

    private static EntityType<?> entity(Class<?> type) {
        EntityType<?> e = mock(EntityType.class);
        when(e.getJavaType()).thenAnswer(inv -> type);
        return e;
    }

    private static EntityManager emWith(Class<?>... entities) {
        Set<EntityType<?>> set = new LinkedHashSet<>();
        for (Class<?> c : entities) set.add(entity(c));
        Metamodel metamodel = mock(Metamodel.class);
        when(metamodel.getEntities()).thenReturn(set);
        EntityManager em = mock(EntityManager.class);
        when(em.getMetamodel()).thenReturn(metamodel);
        return em;
    }

    @Test
    void noEntityOfTheirOwnMeansTheDefault() {
        UserType type = config.jpaUserType(emWith(TskJpaUser.class, NotAUser.class), new MockEnvironment());

        assertThat(type.type()).isEqualTo(TskJpaUser.class);
        assertThat(type.newUser()).isInstanceOf(TskJpaUser.class);
    }

    @Test
    void theOneEntityTheDeveloperWroteIsFoundWithNoSetting() {
        UserType type = config.jpaUserType(emWith(TskJpaUser.class, MyUser.class, NotAUser.class), new MockEnvironment());

        assertThat(type.type()).isEqualTo(MyUser.class);
        assertThat(type.newUser()).isInstanceOf(MyUser.class);
    }

    @Test
    void severalEntitiesNeedTheSettingToChoose() {
        EntityManager em = emWith(TskJpaUser.class, MyUser.class, OtherUser.class);

        assertThatThrownBy(() -> config.jpaUserType(em, new MockEnvironment()))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("tsk.auth.user.type");
        assertThat(config.jpaUserType(em, new MockEnvironment().withProperty("tsk.auth.user.type", "OtherUser")).type())
                .isEqualTo(OtherUser.class);
    }
}
