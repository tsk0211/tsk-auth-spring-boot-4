package dev.tsk.auth.autoconfigure.security;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The list of paths that need a verified email once tsk.auth.security.require-verified-email is on. */
class VerifiedEmailRequiredPathsTest {

    private static Map<String, Object> unverified() {
        Map<String, Object> c = new HashMap<>();
        c.put("sub", "u1");
        c.put("email_verified", false);
        return c;
    }

    private static VerifiedEmailPolicy policy(String... required) {
        return new VerifiedEmailPolicy(true, List.of(required), List.of());
    }

    @Test
    void onlyTheListedPathsNeedAVerifiedEmail() {
        VerifiedEmailPolicy p = policy("/api/orders/**", "/api/payments");
        assertThat(p.blocks("GET", "/api/orders/1", unverified())).isTrue();
        assertThat(p.blocks("POST", "/api/orders", unverified())).isTrue();
        assertThat(p.blocks("GET", "/api/payments", unverified())).isTrue();
        // everything else stays open to an unverified user
        assertThat(p.blocks("GET", "/api/catalog", unverified())).isFalse();
        assertThat(p.blocks("GET", "/v1/auth/sessions", unverified())).isFalse();
        assertThat(p.blocks("GET", "/api/payments/history", unverified())).isFalse();
    }

    @Test
    void anEntryCanBeLimitedToOneHttpMethod() {
        VerifiedEmailPolicy p = policy("POST:/api/orders/**", "delete:/api/accounts/*");
        assertThat(p.blocks("POST", "/api/orders/7", unverified())).isTrue();
        assertThat(p.blocks("GET", "/api/orders/7", unverified())).isFalse();
        assertThat(p.blocks("DELETE", "/api/accounts/9", unverified())).isTrue();
        assertThat(p.blocks("PUT", "/api/accounts/9", unverified())).isFalse();
        assertThat(p.blocks(null, "/api/orders/7", unverified())).isFalse();   // unknown method matches only method-less entries
    }

    @Test
    void theExemptPathsAlwaysWinSoNobodyIsLockedOutOfVerifying() {
        VerifiedEmailPolicy p = policy("/v1/auth/**", "/**");
        for (String path : List.of("/v1/auth/verifications/confirmations", "/v1/auth/verifications",
                "/v1/auth/accounts/u1", "/v1/auth/accounts/u1/email")) {
            assertThat(p.blocks("POST", path, unverified())).as(path).isFalse();
        }
        assertThat(p.blocks("POST", "/v1/auth/sessions/SE1/tokens", unverified())).as("refresh").isFalse();
        assertThat(p.blocks("DELETE", "/v1/auth/sessions", unverified())).as("leave").isFalse();
        assertThat(p.blocks("GET", "/v1/auth/sessions", unverified())).isTrue();
    }

    @Test
    void anEmptyListMeansEveryPathExceptTheExemptOnes() {
        VerifiedEmailPolicy p = new VerifiedEmailPolicy(true, List.of(), List.of());
        assertThat(p.blocks("GET", "/api/anything", unverified())).isTrue();
        assertThat(p.blocks("GET", "/v1/auth/accounts/u1", unverified())).isFalse();
        VerifiedEmailPolicy legacy = new VerifiedEmailPolicy(true, List.of());
        assertThat(legacy.blocks("/api/anything", unverified())).isTrue();
    }

    @Test
    void theMasterSwitchStillDecidesEverything() {
        VerifiedEmailPolicy off = new VerifiedEmailPolicy(false, List.of("/api/orders/**"), List.of());
        assertThat(off.blocks("GET", "/api/orders/1", unverified())).isFalse();
        assertThat(off.required()).isFalse();
    }

    @Test
    void verifiedUsersAndMachineTokensAreNeverBlocked() {
        VerifiedEmailPolicy p = policy("/api/orders/**");
        Map<String, Object> verified = unverified();
        verified.put("email_verified", true);
        assertThat(p.blocks("GET", "/api/orders/1", verified)).isFalse();
        Map<String, Object> machine = unverified();
        machine.put("grant_type", "client_credentials");
        assertThat(p.blocks("GET", "/api/orders/1", machine)).isFalse();
        assertThat(p.blocks("GET", "/api/orders/1", null)).isFalse();
    }

    @Test
    void extraExemptPathsStillApply() {
        VerifiedEmailPolicy p = new VerifiedEmailPolicy(true, List.of("/api/**"), List.of("/api/public/**"));
        assertThat(p.blocks("GET", "/api/public/info", unverified())).isFalse();
        assertThat(p.blocks("GET", "/api/private", unverified())).isTrue();
    }

    @Test
    void aBadEntryFailsStartupWithItsText() {
        assertThatThrownBy(() -> policy("api/orders")).hasMessageContaining("api/orders").hasMessageContaining("verified-email-required-paths");
        assertThatThrownBy(() -> policy("FETCH:/api/orders")).hasMessageContaining("unknown HTTP method");
        assertThat(new VerifiedEmailPolicy(true, java.util.Arrays.asList("", null, "/api/x"), null).blocks("GET", "/api/x", unverified())).isTrue();
    }
}
