package dev.tsk.sample.it;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Sign-up, login, tokens, cookies, refresh, logout, sessions, lockout. Everything goes through the gateway. */
class AuthFlowIT extends StackTest {

    @Test
    void A1_sign_up_accepts_a_good_account_and_rejects_bad_ones() {
        Client c = Client.gateway();
        String email = Client.uniqueEmail("a1");

        Client.Resp ok = c.signUp(email, Client.PASSWORD, "Ada Lovelace");
        assertThat(ok.status()).isEqualTo(201);
        assertThat(ok.json().fieldNames()).toIterable().contains("message", "email", "userId", "username");

        assertThat(c.signUp(email, Client.PASSWORD, "Ada Lovelace").status()).as("duplicate email").isEqualTo(409);
        assertThat(c.signUp(Client.uniqueEmail("a1"), "short", "Ada Lovelace").status()).as("short password").isEqualTo(400);
        assertThat(c.signUp(Client.uniqueEmail("a1"), "x".repeat(73), "Ada Lovelace").status())
                .as("password longer than 72 bytes").isEqualTo(400);
    }

    @Test
    void A2_login_returns_tokens_and_three_cookies() {
        Client c = Client.newUser("a2");

        assertThat(c.accessToken).isNotBlank();
        assertThat(c.sessionId).startsWith("SE");
        assertThat(c.userId).startsWith("US");
        assertThat(c.cookie("_rf")).as("refresh cookie").isNotBlank();
        assertThat(c.cookieIsHttpOnly("_rf")).as("scripts must not read the refresh cookie").isTrue();
        assertThat(c.cookiePath("_rf")).isEqualTo("/v1/auth");
        assertThat(c.cookie("_sid")).as("session id cookie").isNotBlank();
        assertThat(c.cookie("XSRF-TOKEN")).as("CSRF token cookie").isNotBlank();
        assertThat(c.cookieIsHttpOnly("XSRF-TOKEN")).as("scripts must read the CSRF cookie").isFalse();
    }

    @Test
    void A3_refresh_needs_the_csrf_header() {
        Client c = Client.newUser("a3");
        String path = "/v1/auth/sessions/" + c.sessionId + "/tokens";

        Client.Resp without = c.send("POST", path, null, Map.of());
        assertThat(without.status()).as("refresh without the CSRF header").isIn(401, 403);

        Client.Resp with = c.send("POST", path, null, Map.of("X-XSRF-TOKEN", c.cookie("XSRF-TOKEN")));
        assertThat(with.status()).isEqualTo(200);
        // (A token issued in the same second with the same claims can be byte-identical: there is no per-token id.)
        assertThat(with.text("accessToken")).isNotBlank();
        assertThat(c.as(with.text("accessToken"), "GET", "/api/whoami", null).status()).as("the new token works").isEqualTo(200);
    }

    @Test
    void A4_logout_ends_the_session_but_an_issued_access_token_lives_on() {
        Client c = Client.newUser("a4");
        String refreshPath = "/v1/auth/sessions/" + c.sessionId + "/tokens";
        Map<String, String> csrf = Map.of("X-XSRF-TOKEN", c.cookie("XSRF-TOKEN"));

        assertThat(c.call("DELETE", "/v1/auth/sessions/" + c.sessionId, null).status()).isEqualTo(200);

        // Logout also clears the browser's cookies, so the CSRF check can fail first (403) before the missing session
        // is noticed (401). Either way the refresh is refused.
        assertThat(c.send("POST", refreshPath, null, csrf).status()).as("refresh after logout").isIn(401, 403);
        // The documented trade-off of stateless tokens: the token already issued works until it expires.
        assertThat(c.get("/api/whoami").status()).as("old access token, before it expires").isEqualTo(200);
    }

    @Test
    void A5_wrong_password_and_unknown_user_look_the_same() {
        Client c = Client.newUser("a5");

        Client.Resp wrong = c.submitFactor(c.startLogin(c.email), map("value", "definitely-wrong-1"));
        Client.Resp unknown = c.submitFactor(c.startLogin("nobody-" + System.nanoTime() + "@example.com"), map("value", "whatever-12345"));

        assertThat(wrong.status()).isEqualTo(401);
        assertThat(unknown.status()).isEqualTo(401);
        assertThat(wrong.text("message")).isEqualTo("Invalid credentials");
        assertThat(unknown.text("message")).isEqualTo(wrong.text("message"));
    }

    @Test
    void A6_five_failures_lock_the_user_out_even_for_the_right_password() {
        Client c = Client.gateway();
        String email = Client.uniqueEmail("a6");
        assertThat(c.signUp(email, Client.PASSWORD, "Lock Test").status()).isEqualTo(201);

        for (int i = 1; i <= 5; i++) {
            Client.Resp r = c.submitFactor(c.startLogin(email), map("value", "wrong-password-" + i));
            assertThat(r.status()).isEqualTo(401);
            assertThat(r.text("message")).as("failure " + i).isEqualTo("Invalid credentials");
        }

        Client.Resp sixth = c.submitFactor(c.startLogin(email), map("value", "wrong-password-6"));
        assertThat(sixth.status()).isEqualTo(401);
        assertThat(sixth.text("message")).contains("Too many failed attempts");

        Client.Resp correct = c.submitFactor(c.startLogin(email), map("value", Client.PASSWORD));
        assertThat(correct.status()).as("the right password while locked").isEqualTo(401);
        assertThat(correct.text("message")).contains("Too many failed attempts");
    }

    @Test
    void A7_sessions_can_be_listed_and_all_but_the_current_one_ended() {
        Client first = Client.newUser("a7");
        Client second = Client.gateway();
        assertThat(second.login(first.email, Client.PASSWORD).status()).isEqualTo(201);

        Client.Resp list = first.get("/v1/auth/sessions");
        assertThat(list.status()).isEqualTo(200);
        assertThat(list.body()).contains(first.sessionId).contains(second.sessionId);

        assertThat(first.call("DELETE", "/v1/auth/sessions?exclude=current", null).status()).isEqualTo(200);

        Map<String, String> csrf2 = Map.of("X-XSRF-TOKEN", second.cookie("XSRF-TOKEN"));
        assertThat(second.send("POST", "/v1/auth/sessions/" + second.sessionId + "/tokens", null, csrf2).status())
                .as("the other session was ended").isEqualTo(401);
        Map<String, String> csrf1 = Map.of("X-XSRF-TOKEN", first.cookie("XSRF-TOKEN"));
        assertThat(first.send("POST", "/v1/auth/sessions/" + first.sessionId + "/tokens", null, csrf1).status())
                .as("the current session survives").isEqualTo(200);
    }

    @Test
    void A8_a_user_can_read_their_own_account_but_not_someone_elses() {
        Client ana = Client.newUser("a8a");
        Client bob = Client.newUser("a8b");

        Client.Resp own = ana.get("/v1/auth/accounts/" + ana.userId);
        assertThat(own.status()).isEqualTo(200);
        assertThat(own.text("email")).isEqualTo(ana.email);

        assertThat(ana.get("/v1/auth/accounts/" + bob.userId).status()).as("another user's account").isIn(403, 404);
    }

    @Test
    void A9_providers_lists_the_enabled_login_methods() {
        Client.Resp r = Client.gateway().anonymous("GET", "/v1/auth/providers", null);
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.json().get("password").asBoolean()).isTrue();
        JsonNode providers = r.json().get("providers");
        assertThat(providers.isArray()).isTrue();
        assertThat(providers).as("no social provider is configured in the sample").isEmpty();
    }

    @Test
    void A10_changing_the_password_ends_the_old_one() {
        Client c = Client.newUser("a10");
        Client.Resp changed = c.call("PUT", "/v1/auth/accounts/" + c.userId + "/password",
                map("currentPassword", Client.PASSWORD, "newPassword", "a-brand-new-pass-2"));
        // The request body is defined by AccountApi; a 4xx here would mean the field names differ.
        assertThat(changed.status()).as(changed.body()).isEqualTo(200);

        Client again = Client.gateway();
        assertThat(again.login(c.email, Client.PASSWORD).status()).as("old password").isEqualTo(401);
        assertThat(again.login(c.email, "a-brand-new-pass-2").status()).as("new password").isEqualTo(201);
    }

    @Test
    void sign_up_limit_is_configured_high_for_the_suite_and_does_not_get_in_the_way() {
        // The library limits sign-ups per client address (tsk.auth.registration.max-per-ip, default 20 an hour; the limit
        // itself is tested in TskRegistrationControllerRateLimitTest). The sample raises it so this suite can create users.
        Client c = Client.gateway();
        for (int i = 0; i < 6; i++) {
            assertThat(c.signUp(Client.uniqueEmail("flood"), Client.PASSWORD, "Flood Test").status()).isEqualTo(201);
        }
    }

    @Test
    void A11_a_malformed_email_is_a_400_not_a_conflict() {
        Client c = Client.gateway();
        for (String bad : new String[] {"not-an-email", "double-at@@example.com", "no-domain@", "dots@example..com", "space in@example.com"}) {
            Client.Resp r = c.signUp(bad, Client.PASSWORD, "Ada Lovelace");
            assertThat(r.status()).as(bad).isEqualTo(400);
            assertThat(r.text("message")).as(bad).isEqualTo("Invalid email address");
        }
        // 409 is reserved for "already registered"
        String email = Client.uniqueEmail("a11");
        c.signUp(email, Client.PASSWORD, "Ada Lovelace");
        assertThat(c.signUp(email, Client.PASSWORD, "Ada Lovelace").status()).isEqualTo(409);
    }

    @Test
    void A12_a_library_route_without_a_token_is_a_401_not_a_redirect() {
        // With the OAuth2 login modules present this used to be a 302 to /login, which a single-page app follows to a 404.
        Client c = Client.gateway();
        assertThat(c.anonymous("GET", "/v1/auth/sessions", null).status()).isEqualTo(401);
        assertThat(c.anonymous("GET", "/v1/auth/accounts/someone/factors", null).status()).isEqualTo(401);

        Client.Resp bad = c.send("GET", "/v1/auth/sessions", null, Map.of("Authorization", "Bearer not-a-token"));
        assertThat(bad.status()).isEqualTo(401);
    }
}
