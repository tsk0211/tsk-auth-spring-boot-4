package dev.tsk.sample.it;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** The gateway: token validation, public routes, forged headers, and the trust relationship with the agent service. */
class GatewayIT extends StackTest {

    @Test
    void G1_login_works_through_the_gateway() {
        Client c = Client.newUser("g1");
        assertThat(c.get("/api/whoami").status()).isEqualTo(200);
    }

    @Test
    void G2_a_protected_route_needs_a_valid_token() {
        Client c = Client.gateway();

        Client.Resp none = c.anonymous("GET", "/api/agents", null);
        assertThat(none.status()).isEqualTo(401);
        assertThat(none.text("code")).isEqualTo("TOKEN_MISSING");

        Client.Resp bad = c.send("GET", "/api/agents", null, Map.of("Authorization", "Bearer not-a-real-token"));
        assertThat(bad.status()).isEqualTo(401);
        assertThat(bad.text("code")).isEqualTo("TOKEN_INVALID");
    }

    @Test
    void G3_a_public_route_needs_no_token() {
        Client.Resp r = Client.gateway().anonymous("GET", "/api/public/ping", null);
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.text("status")).isEqualTo("ok");
    }

    @Test
    void G4_a_forged_identity_header_is_ignored_by_the_gateway() {
        Client ana = Client.newUser("g4a");
        Client bob = Client.newUser("g4b");

        // Bob's valid token plus a header claiming to be Ana: the gateway removes the header and adds Bob's identity.
        Client.Resp r = ana.send("GET", "/api/whoami", null, Map.of(
                "Authorization", "Bearer " + bob.accessToken,
                "X-User-Id", ana.userId,
                "X-User-Global-Roles", "OWNER"));
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.text("userId")).isEqualTo(bob.userId);
        assertThat(r.json().get("roles").toString()).doesNotContain("OWNER");
    }

    @Test
    void G5_the_agent_service_trusts_headers_so_it_must_not_be_reachable_directly() {
        Client direct = new Client(Stack.agent());

        assertThat(direct.anonymous("GET", "/api/whoami", null).status())
                .as("no identity headers at all").isEqualTo(401);

        // This is WHY the agent service's port is not published in Docker Compose: whoever can reach it directly
        // can claim any identity. The gateway is the only thing that vouches for a caller.
        Client.Resp forged = direct.send("GET", "/api/whoami", null, Map.of("X-User-Id", "USFORGED000000000000000000000000000000000000000", "X-User-Global-Roles", "USER"));
        assertThat(forged.status()).isEqualTo(200);
        assertThat(forged.text("userId")).isEqualTo("USFORGED000000000000000000000000000000000000000");
    }

    @Test
    void G6_the_jwks_endpoint_publishes_an_rs256_signing_key() {
        Client.Resp r = Client.gateway().anonymous("GET", "/.well-known/jwks.json", null);
        assertThat(r.status()).isEqualTo(200);
        JsonNode keys = r.json().get("keys");
        assertThat(keys.size()).isGreaterThanOrEqualTo(1);
        assertThat(keys.get(0).get("kty").asText()).isEqualTo("RSA");
        assertThat(keys.get(0).has("kid")).isTrue();
        assertThat(keys.get(0).has("d")).as("the private exponent must never be published").isFalse();
    }

    @Test
    void G7_the_owner_reaches_the_admin_api_through_the_gateway_and_a_user_does_not() {
        assertThat(Client.owner().get("/v1/auth/admin/metadata").status()).isEqualTo(200);
        assertThat(Client.newUser("g7").get("/v1/auth/admin/metadata").status()).isIn(401, 403);
    }
}
