package dev.tsk.auth.core.user;

import dev.tsk.auth.core.model.BaseUser;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class UserTypesTest {

    static class DefaultUser extends BaseUser {}
    static class MyUser extends BaseUser { String companyName; }
    static class OtherUser extends BaseUser {}
    static abstract class AbstractUser extends BaseUser {}
    static class NoDefaultConstructor extends BaseUser { NoDefaultConstructor(String x) {} }
    static class ProtectedConstructor extends BaseUser { protected ProtectedConstructor() {} }

    private static List<Class<? extends BaseUser>> known(Class<? extends BaseUser>... classes) {
        return List.of(classes);
    }

    @SafeVarargs
    private static Class<? extends BaseUser> choose(String configured, Class<? extends BaseUser>... classes) {
        return UserTypes.choose(known(classes), DefaultUser.class, configured);
    }

    @Test
    void theOneClassTheDeveloperWroteIsUsedWithNoSetting() {
        assertThat(choose(null, DefaultUser.class, MyUser.class)).isEqualTo(MyUser.class);
    }

    @Test
    void withNoClassOfTheirOwnTheDefaultIsUsed() {
        assertThat(choose(null, DefaultUser.class)).isEqualTo(DefaultUser.class);
        assertThat(choose("", DefaultUser.class)).isEqualTo(DefaultUser.class);
        assertThat(UserTypes.choose(List.of(), DefaultUser.class, null)).as("default not even registered").isEqualTo(DefaultUser.class);
    }

    @Test
    void severalCandidatesFailStartupNamingThemAndTheSetting() {
        assertThatThrownBy(() -> choose(null, DefaultUser.class, MyUser.class, OtherUser.class))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("MyUser").hasMessageContaining("OtherUser")
                .hasMessageContaining("tsk.auth.user.type");
    }

    @Test
    void theSettingChoosesAmongSeveralByFullOrSimpleName() {
        assertThat(choose(MyUser.class.getName(), DefaultUser.class, MyUser.class, OtherUser.class)).isEqualTo(MyUser.class);
        assertThat(choose("OtherUser", DefaultUser.class, MyUser.class, OtherUser.class)).isEqualTo(OtherUser.class);
        assertThat(choose(" MyUser ", DefaultUser.class, MyUser.class)).isEqualTo(MyUser.class);
    }

    @Test
    void theSettingCanAlsoSelectTheDefault() {
        assertThat(choose("DefaultUser", DefaultUser.class, MyUser.class)).isEqualTo(DefaultUser.class);
    }

    @Test
    void aSettingThatMatchesNothingFailsStartupListingWhatIsKnown() {
        assertThatThrownBy(() -> choose("com.acme.Nope", DefaultUser.class, MyUser.class))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("com.acme.Nope").hasMessageContaining("MyUser");
    }

    @Test
    void userTypeMakesEmptyInstancesOfTheClass() {
        UserType type = new UserType(MyUser.class);

        assertThat(type.type()).isEqualTo(MyUser.class);
        assertThat(type.newUser()).isInstanceOf(MyUser.class).isNotSameAs(type.newUser());
    }

    @Test
    void aProtectedNoArgConstructorIsEnoughLikeJpaItself() {
        assertThat(new UserType(ProtectedConstructor.class).newUser()).isInstanceOf(ProtectedConstructor.class);
    }

    @Test
    void aClassThatCannotBeBuiltFailsAtStartupWithAClearMessage() {
        assertThatThrownBy(() -> new UserType(NoDefaultConstructor.class))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("no-argument constructor");
        assertThatThrownBy(() -> new UserType(AbstractUser.class))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("abstract");
    }
}
