package dev.tsk.auth.autoconfigure.user;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.user.Sensitive;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Which of a developer's fields are part of the profile, and which a client may set. */
class UserFieldsTest {

    private static UserFields of(Class<? extends BaseUser> c) {
        return UserFields.of(c, List.of(), List.of());
    }

    @Test
    void everyFieldTheDeveloperAddedIsReadableAndWritableByDefault() {
        UserFields fields = of(Member.class);

        for (String name : List.of("companyName", "age", "birthDate", "tier", "newsletter", "visits")) {
            assertThat(fields.all().get(name).readable()).as(name + " readable").isTrue();
            assertThat(fields.all().get(name).writable()).as(name + " writable").isTrue();
        }
    }

    @Test
    void sensitiveFieldsAreNeitherReadableNorWritable() {
        UserFields fields = of(Member.class);

        for (String name : List.of("internalScore", "billingId")) {
            assertThat(fields.all().get(name).readable()).as(name + " readable").isFalse();
            assertThat(fields.all().get(name).writable()).as(name + " writable").isFalse();
        }
    }

    @Test
    void aFinalFieldIsVisibleButNotWritable() {
        assertThat(of(Member.class).all().get("createdVia").readable()).isTrue();
        assertThat(of(Member.class).all().get("createdVia").writable()).isFalse();
    }

    @Test
    void staticAndTransientFieldsAreNotProfileData() {
        assertThat(of(Member.class).all()).doesNotContainKeys("CONSTANT", "cache");
    }

    @Test
    void fieldsOfTheBaseUserAreNotCustomFields() {
        assertThat(of(Member.class).all()).doesNotContainKeys("email", "username", "status", "phoneNumber", "emailVerified");
    }

    @Test
    void thePlainBaseUserHasNoCustomFields() {
        assertThat(of(BaseUser.class).isEmpty()).isTrue();
    }

    @Test
    void propertiesCanMarkFieldsSensitiveOrReadOnlyWithoutTouchingTheClass() {
        UserFields fields = UserFields.of(Member.class, List.of("companyName"), List.of("locked", "age"));

        assertThat(fields.all().get("companyName").readable()).isFalse();
        assertThat(fields.all().get("companyName").writable()).isFalse();
        assertThat(fields.all().get("locked").readable()).isTrue();
        assertThat(fields.all().get("locked").writable()).isFalse();
        assertThat(fields.all().get("age").writable()).isFalse();
        assertThat(fields.all().get("tier").writable()).as("untouched").isTrue();
    }

    @Test
    void aPropertyNamingAFieldThatDoesNotExistIsHarmless() {
        assertThat(UserFields.of(Member.class, List.of("nope"), List.of("alsoNope")).all()).containsKey("companyName");
    }

    // ── names the profile already uses ────────────────────────────────────────

    static class ShadowsRole extends BaseUser { String role; }
    static class HidesItsRole extends BaseUser { @Sensitive String role = "x"; String nickname; }

    @Test
    void aFieldCannotReuseANameTheProfileAlreadyCarries() {
        assertThatThrownBy(() -> of(ShadowsRole.class))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("'role'").hasMessageContaining("@Sensitive");
    }

    @Test
    void aSensitiveFieldMayUseThoseNamesBecauseItIsNeverShown() {
        UserFields fields = of(HidesItsRole.class);

        assertThat(fields.all().get("role").readable()).isFalse();
        assertThat(fields.all().get("nickname").readable()).isTrue();
    }

    // ── @Sensitive on a getter (JPA property access) ──────────────────────────

    static class PropertyAccess extends BaseUser {
        private String token;
        private String nickname;
        @Sensitive public String getToken() { return token; }
        public String getNickname() { return nickname; }
    }

    @Test
    void sensitiveOnTheGetterCounts() {
        UserFields fields = of(PropertyAccess.class);

        assertThat(fields.all().get("token").readable()).isFalse();
        assertThat(fields.all().get("token").writable()).isFalse();
        assertThat(fields.all().get("nickname").writable()).isTrue();
    }

    // ── inheritance: the app's own superclasses count ─────────────────────────

    static class Mid extends BaseUser { String department; }
    static class Leaf extends Mid { String team; }

    @Test
    void fieldsOfTheApplicationsOwnSuperclassesAreIncluded() {
        assertThat(of(Leaf.class).all().keySet()).containsExactly("department", "team");
    }

    @Test
    void readOnlyUserOfAnotherClassIsNotRead() {
        UserFieldBinder binder = new UserFieldBinder(of(Member.class), new com.fasterxml.jackson.databind.ObjectMapper(), null, false);
        assertThat(binder.read(new BaseUser())).isEmpty();
        assertThat(Set.copyOf(binder.read(new Member()).keySet())).contains("companyName").doesNotContain("internalScore");
        assertThat(Map.of()).isEmpty();
    }
}
