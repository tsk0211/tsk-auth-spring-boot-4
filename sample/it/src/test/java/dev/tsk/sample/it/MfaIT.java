package dev.tsk.sample.it;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Second factors: TOTP, shared backup codes, SMS (code read from the dev outbox), step-up, WebAuthn start. */
class MfaIT extends StackTest {

    /** A signed-in user with an active TOTP factor. */
    private record TotpUser(Client client, String factorId, String secret, JsonNode backupCodes) { }

    private static TotpUser userWithTotp(String prefix) {
        Client c = Client.newUser(prefix);
        Client.Resp enroll = c.post("/v1/auth/accounts/" + c.userId + "/factors", map("type", "TOTP", "label", "phone"));
        assertThat(enroll.status()).isEqualTo(201);
        String factorId = enroll.json().get("factor").get("id").asText();
        String secret = enroll.json().get("setup").get("secret").asText();
        assertThat(enroll.json().get("factor").get("status").asText()).isEqualTo("PENDING");
        assertThat(enroll.json().get("setup").get("qrUri").asText()).startsWith("otpauth://totp/");

        Client.Resp confirm = c.call("PATCH", "/v1/auth/accounts/" + c.userId + "/factors/" + factorId, map("proof", Totp.now(secret)));
        assertThat(confirm.status()).as(confirm.body()).isEqualTo(200);
        assertThat(confirm.json().get("factor").get("status").asText()).isEqualTo("ACTIVE");
        return new TotpUser(c, factorId, secret, confirm.json().get("backupCodes"));
    }

    /** Password step of a new login for a user with a second factor. Returns the login id. */
    private static String passwordStep(Client c, String email) {
        String loginId = c.startLogin(email);
        Client.Resp r = c.submitFactor(loginId, map("value", Client.PASSWORD));
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.text("status")).isEqualTo("mfa");
        return loginId;
    }

    @Test
    void M1_totp_enrollment_confirm_and_login_with_the_code() {
        TotpUser u = userWithTotp("m1");

        Client fresh = Client.gateway();
        String loginId = fresh.startLogin(u.client().email);
        Client.Resp first = fresh.submitFactor(loginId, map("value", Client.PASSWORD));
        assertThat(first.status()).as("the password alone no longer completes the login").isEqualTo(200);
        assertThat(first.text("status")).isEqualTo("mfa");
        assertThat(first.json().get("factors").get(0).get("type").asText()).isEqualTo("TOTP");

        // The code that confirmed enrollment has its step marked as used, so use the next step's code.
        Client.Resp second = fresh.submitFactor(loginId, map("type", "TOTP", "value", Totp.next(u.secret()), "factorId", u.factorId()));
        assertThat(second.status()).as(second.body()).isEqualTo(201);
        assertThat(second.text("accessToken")).isNotBlank();
    }

    @Test
    void M2_the_first_confirmed_factor_returns_ten_single_use_backup_codes() {
        TotpUser u = userWithTotp("m2");
        assertThat(u.backupCodes().size()).isEqualTo(10);
        String code = u.backupCodes().get(0).asText();

        Client one = Client.gateway();
        Client.Resp ok = one.submitFactor(passwordStep(one, u.client().email), map("value", code));
        assertThat(ok.status()).as("a backup code completes the second step").isEqualTo(201);

        Client two = Client.gateway();
        Client.Resp again = two.submitFactor(passwordStep(two, u.client().email), map("value", code));
        assertThat(again.status()).as("the same backup code a second time").isEqualTo(401);
    }

    @Test
    void M3_a_totp_code_cannot_be_replayed() {
        TotpUser u = userWithTotp("m3");
        String code = Totp.next(u.secret());

        Client one = Client.gateway();
        Client.Resp ok = one.submitFactor(passwordStep(one, u.client().email), map("type", "TOTP", "value", code, "factorId", u.factorId()));
        assertThat(ok.status()).isEqualTo(201);

        Client two = Client.gateway();
        Client.Resp replay = two.submitFactor(passwordStep(two, u.client().email), map("type", "TOTP", "value", code, "factorId", u.factorId()));
        assertThat(replay.status()).as("the same code in the same 30 second step").isEqualTo(401);
    }

    @Test
    void M4_removing_an_active_factor_needs_the_step_up_code_header() {
        TotpUser u = userWithTotp("m4");
        String path = "/v1/auth/accounts/" + u.client().userId + "/factors/" + u.factorId();

        Client.Resp without = u.client().call("DELETE", path, null);
        assertThat(without.status()).as("no step-up code").isNotEqualTo(200).isLessThan(500);

        Client.Resp with = u.client().send("DELETE", path, null, Map.of(
                "Authorization", "Bearer " + u.client().accessToken,
                "X-Step-Up-Code", Totp.next(u.secret())));
        assertThat(with.status()).as(with.body()).isEqualTo(204);

        Client.Resp list = u.client().get("/v1/auth/accounts/" + u.client().userId + "/factors");
        assertThat(list.body()).as("the factor is gone").doesNotContain(u.factorId());
    }

    @Test
    void M5_sms_factor_codes_are_delivered_to_the_sender_and_log_in_a_user() {
        Client c = Client.newUser("m5");
        String phone = "+1415555" + String.format("%04d", (int) (Math.random() * 10_000));

        Client.Resp enroll = c.post("/v1/auth/accounts/" + c.userId + "/factors", map("type", "SMS", "phone", phone));
        assertThat(enroll.status()).as(enroll.body()).isEqualTo(201);
        assertThat(enroll.json().get("setup").get("phone").asText()).as("the number is masked in the response").contains("*");
        String factorId = enroll.json().get("factor").get("id").asText();

        String enrollCode = lastWord(latestOutboxText("SMS", phone));
        Client.Resp confirm = c.call("PATCH", "/v1/auth/accounts/" + c.userId + "/factors/" + factorId, map("proof", enrollCode));
        assertThat(confirm.status()).as(confirm.body()).isEqualTo(200);

        Client fresh = Client.gateway();
        String loginId = passwordStep(fresh, c.email);
        Client.Resp challenge = fresh.anonymous("POST", "/v1/auth/sessions/" + loginId + "/challenges", map("factorId", factorId));
        assertThat(challenge.status()).as(challenge.body()).isEqualTo(200);

        String loginCode = lastWord(latestOutboxText("SMS", phone));
        Client.Resp done = fresh.submitFactor(loginId, map("type", "SMS", "value", loginCode, "factorId", factorId));
        assertThat(done.status()).as(done.body()).isEqualTo(201);
    }

    @Test
    void M6_a_wrong_second_factor_code_is_refused() {
        TotpUser u = userWithTotp("m6");
        Client c = Client.gateway();
        Client.Resp r = c.submitFactor(passwordStep(c, u.client().email), map("type", "TOTP", "value", "000000", "factorId", u.factorId()));
        assertThat(r.status()).isEqualTo(401);
        assertThat(r.text("message")).isEqualTo("Invalid MFA code");
    }

    @Test
    void M7_webauthn_is_enabled_and_enrollment_can_be_started() {
        Client c = Client.newUser("m7");
        Client.Resp start = c.post("/v1/auth/accounts/" + c.userId + "/factors", map("type", "WEBAUTHN", "label", "my key"));
        // A real authenticator cannot be driven from a test, so only the start of enrollment is checked. The response
        // carries the options a browser passes to navigator.credentials.create().
        assertThat(start.status()).as(start.body()).isEqualTo(201);
        assertThat(start.json().get("factor").get("type").asText()).isEqualTo("WEBAUTHN");
        assertThat(start.json().get("factor").get("status").asText()).isEqualTo("PENDING");
        assertThat(start.json().has("setup")).isTrue();
    }
}
