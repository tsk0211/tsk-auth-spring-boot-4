package dev.tsk.sample.it;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The application's own user class (SampleUser extends JpaBaseUser): typed fields at sign-up, in the profile and in
 * PATCH, with validation, a read-only field and a @Sensitive field. No controller exists for any of this in the sample.
 */
class CustomUserIT extends StackTest {

    private static Map<String, Object> fullSignUp(String email) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("email", email);
        m.put("password", Client.PASSWORD);
        m.put("displayName", "Ana Lima");
        m.put("birthDate", "1994-05-01");
        m.put("plan", "PRO");
        m.put("companyId", "acme");     // read-only: a client cannot set it
        m.put("internalScore", 999);    // @Sensitive: ignored, never returned
        return m;
    }

    @Test
    void U1_custom_fields_are_stored_and_returned_in_the_profile() {
        Client c = Client.gateway();
        String email = Client.uniqueEmail("u1");
        assertThat(c.anonymous("POST", "/v1/auth/accounts", fullSignUp(email)).status()).isEqualTo(201);
        assertThat(c.login(email, Client.PASSWORD).status()).isEqualTo(201);

        JsonNode profile = c.get("/v1/auth/accounts/" + c.userId).json();
        assertThat(profile.get("displayName").asText()).isEqualTo("Ana Lima");
        assertThat(profile.get("birthDate").asText()).isEqualTo("1994-05-01");
        assertThat(profile.get("plan").asText()).isEqualTo("PRO");
        // the base fields are still there
        assertThat(profile.get("email").asText()).isEqualTo(email);
        assertThat(profile.get("status").asText()).isEqualTo("ACTIVE");
    }

    @Test
    void U2_invalid_values_are_a_400_with_errors_by_field_and_nothing_is_saved() {
        Client c = Client.gateway();
        String email = Client.uniqueEmail("u2");

        Client.Resp missing = c.signUp(email, Client.PASSWORD, null);
        assertThat(missing.status()).isEqualTo(400);
        assertThat(missing.json().get("errors").get("displayName").asText()).isEqualTo("must not be blank");

        Map<String, Object> badPlan = fullSignUp(email);
        badPlan.put("plan", "GOLD");
        Client.Resp plan = c.anonymous("POST", "/v1/auth/accounts", badPlan);
        assertThat(plan.status()).isEqualTo(400);
        assertThat(plan.json().get("errors").get("plan").asText()).contains("FREE", "PRO");

        Map<String, Object> badDate = fullSignUp(email);
        badDate.put("birthDate", "yesterday");
        assertThat(c.anonymous("POST", "/v1/auth/accounts", badDate).json().get("errors").has("birthDate")).isTrue();

        Map<String, Object> tooShort = fullSignUp(email);
        tooShort.put("displayName", "A");
        assertThat(c.anonymous("POST", "/v1/auth/accounts", tooShort).json().get("errors").has("displayName")).isTrue();

        // none of those attempts created the account
        assertThat(c.login(email, Client.PASSWORD).status()).isEqualTo(401);
    }

    @Test
    void U3_a_sensitive_field_is_never_returned_and_never_accepted() {
        Client c = Client.gateway();
        String email = Client.uniqueEmail("u3");
        c.anonymous("POST", "/v1/auth/accounts", fullSignUp(email));
        c.login(email, Client.PASSWORD);

        JsonNode profile = c.get("/v1/auth/accounts/" + c.userId).json();
        assertThat(profile.has("internalScore")).as("returned in the profile").isFalse();

        Client.Resp patch = c.call("PATCH", "/v1/auth/accounts/" + c.userId, Map.of("internalScore", 1, "displayName", "Ana L."));
        assertThat(patch.status()).isEqualTo(200);
        assertThat(patch.json().has("internalScore")).isFalse();
        // the response does not reveal that internalScore is a real field: the same as sending an unknown field
        Client.Resp unknown = c.call("PATCH", "/v1/auth/accounts/" + c.userId, Map.of("noSuchField", 1));
        assertThat(unknown.status()).isEqualTo(patch.status());
    }

    @Test
    void U4_patch_changes_only_what_is_sent_and_null_clears_an_optional_field() {
        Client c = Client.gateway();
        String email = Client.uniqueEmail("u4");
        c.anonymous("POST", "/v1/auth/accounts", fullSignUp(email));
        c.login(email, Client.PASSWORD);
        String path = "/v1/auth/accounts/" + c.userId;

        assertThat(c.call("PATCH", path, Map.of("displayName", "Ana L.")).status()).isEqualTo(200);
        JsonNode after = c.get(path).json();
        assertThat(after.get("displayName").asText()).isEqualTo("Ana L.");
        assertThat(after.get("plan").asText()).as("not sent, not changed").isEqualTo("PRO");
        assertThat(after.get("birthDate").asText()).as("not sent, not changed").isEqualTo("1994-05-01");

        Map<String, Object> clear = new LinkedHashMap<>();
        clear.put("birthDate", null);
        assertThat(c.call("PATCH", path, clear).status()).isEqualTo(200);
        assertThat(c.get(path).json().get("birthDate").isNull()).as("null clears an optional field").isTrue();

        Client.Resp invalid = c.call("PATCH", path, Map.of("displayName", "A"));
        assertThat(invalid.status()).isEqualTo(400);
        assertThat(c.get(path).json().get("displayName").asText()).as("a bad PATCH changes nothing").isEqualTo("Ana L.");
    }

    @Test
    void U5_a_read_only_field_is_shown_but_a_client_cannot_set_it() {
        Client c = Client.gateway();
        String email = Client.uniqueEmail("u5");
        c.anonymous("POST", "/v1/auth/accounts", fullSignUp(email));   // sends companyId = acme
        c.login(email, Client.PASSWORD);
        String path = "/v1/auth/accounts/" + c.userId;

        JsonNode profile = c.get(path).json();
        assertThat(profile.has("companyId")).as("shown in the profile").isTrue();
        assertThat(profile.get("companyId").isNull()).as("not set by sign-up").isTrue();

        c.call("PATCH", path, Map.of("companyId", "hacked"));
        assertThat(c.get(path).json().get("companyId").isNull()).as("not changed by PATCH").isTrue();
    }

    @Test
    void U6_the_platform_owner_is_a_sample_user_too() {
        // Created at startup by the bootstrap, with no sign-up: proves other creation paths work with the custom
        // class (and why Hibernate's persist-time validation is off in the sample).
        Client owner = Client.owner();
        JsonNode profile = owner.get("/v1/auth/accounts/" + owner.userId).json();
        assertThat(profile.get("email").asText()).isEqualTo(Stack.OWNER_EMAIL);
        assertThat(profile.has("displayName")).isTrue();
        assertThat(profile.get("plan").asText()).isEqualTo("FREE");
    }
}
