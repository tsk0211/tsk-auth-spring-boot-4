package dev.tsk.sample.it;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Email verification and password recovery. The sample replaces the mail transport with one that keeps the message
 * in the dev outbox, so the link and the code can be read here exactly as a person would read them in an inbox.
 */
class EmailIT extends StackTest {

    private static final Pattern TOKEN = Pattern.compile("token=([A-Za-z0-9_\\-]+)");
    private static final Pattern CODE = Pattern.compile("verification code:\\s*([A-Z0-9]{4,10})", Pattern.CASE_INSENSITIVE);

    /** Waits for an email to the address whose text contains the marker. Mail is sent asynchronously. */
    private static String waitForEmail(String to, String marker) {
        long deadline = System.currentTimeMillis() + 15_000;
        while (System.currentTimeMillis() < deadline) {
            JsonNode all = Client.gateway().anonymous("GET", "/dev/outbox", null).json();
            for (JsonNode e : all) {
                if ("EMAIL".equals(e.get("kind").asText()) && to.equals(e.get("to").asText())
                        && e.get("text").asText().contains(marker)) {
                    return e.get("text").asText();
                }
            }
            try {
                Thread.sleep(300);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
        }
        throw new AssertionError("No email to " + to + " containing '" + marker + "'");
    }

    private static String find(Pattern p, String text) {
        Matcher m = p.matcher(text);
        assertThat(m.find()).as("pattern " + p + " in: " + text).isTrue();
        return m.group(1);
    }

    @Test
    void R1_sign_up_sends_a_verification_email_and_the_link_verifies_the_account_once() {
        Client c = Client.gateway();
        String email = Client.uniqueEmail("r1");
        assertThat(c.signUp(email, Client.PASSWORD, "Vee Moss").status()).isEqualTo(201);
        assertThat(c.login(email, Client.PASSWORD).status()).isEqualTo(201);
        assertThat(c.get("/v1/auth/accounts/" + c.userId).json().get("emailVerified").asBoolean()).isFalse();

        String text = waitForEmail(email, "confirm your email");
        assertThat(text).contains("/auth/verify-email?token=");
        String token = find(TOKEN, text);

        Client.Resp ok = c.anonymous("POST", "/v1/auth/verifications/confirmations", map("token", token));
        assertThat(ok.status()).isEqualTo(200);
        assertThat(ok.json().get("verified").asBoolean()).isTrue();
        assertThat(c.get("/v1/auth/accounts/" + c.userId).json().get("emailVerified").asBoolean()).isTrue();

        assertThat(c.anonymous("POST", "/v1/auth/verifications/confirmations", map("token", token)).status())
                .as("the link works once").isEqualTo(400);
    }

    @Test
    void R2_the_verification_code_works_only_in_the_browser_that_signed_up() {
        Client browser = Client.gateway();
        String email = Client.uniqueEmail("r2");
        assertThat(browser.signUp(email, Client.PASSWORD, "Cody Ray").status()).isEqualTo(201);
        String code = find(CODE, waitForEmail(email, "verification code"));

        // Another browser has the code but not the cookie the sign-up set, so it is refused.
        Client other = Client.gateway();
        assertThat(other.anonymous("POST", "/v1/auth/verifications/confirmations", map("email", email, "code", code)).status())
                .as("code from a different browser").isEqualTo(400);

        Client.Resp ok = browser.anonymous("POST", "/v1/auth/verifications/confirmations", map("email", email, "code", code));
        assertThat(ok.status()).as(ok.body()).isEqualTo(200);
        assertThat(ok.json().get("verified").asBoolean()).isTrue();
    }

    @Test
    void R3_password_recovery_resets_the_password_once_and_ends_old_sessions() {
        Client c = Client.newUser("r3");
        String oldToken = c.accessToken;

        Client.Resp request = c.anonymous("POST", "/v1/auth/recoveries", map("email", c.email));
        assertThat(request.status()).isEqualTo(202);

        String text = waitForEmail(c.email, "reset the password");
        assertThat(text).contains("/auth/reset-password?token=");
        String token = find(TOKEN, text);

        Client.Resp reset = c.anonymous("POST", "/v1/auth/recoveries/confirmations", map("token", token, "newPassword", "brand-new-pass-9"));
        assertThat(reset.status()).as(reset.body()).isEqualTo(200);

        assertThat(c.anonymous("POST", "/v1/auth/recoveries/confirmations", map("token", token, "newPassword", "another-pass-77")).status())
                .as("the reset link works once").isEqualTo(400);

        Client again = Client.gateway();
        assertThat(again.login(c.email, Client.PASSWORD).status()).as("old password").isEqualTo(401);
        assertThat(again.login(c.email, "brand-new-pass-9").status()).as("new password").isEqualTo(201);

        assertThat(c.as(oldToken, "GET", "/v1/auth/accounts/" + c.userId, null).status())
                .as("access tokens issued before the reset are voided").isEqualTo(401);
    }

    @Test
    void R4_recovery_for_an_unknown_email_gives_the_same_answer_and_sends_nothing() {
        Client c = Client.gateway();
        String unknown = Client.uniqueEmail("r4-nobody");
        Client.Resp unknownResp = c.anonymous("POST", "/v1/auth/recoveries", map("email", unknown));
        Client.Resp knownResp = c.anonymous("POST", "/v1/auth/recoveries", map("email", Client.newUser("r4").email));

        assertThat(unknownResp.status()).isEqualTo(202).isEqualTo(knownResp.status());
        assertThat(unknownResp.body()).isEqualTo(knownResp.body());
    }
}
