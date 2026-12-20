package dev.tsk.auth.autoconfigure;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PublicPathsValidatorTest {

    @Test
    void nullAndEmptyAreFine() {
        assertDoesNotThrow(() -> PublicPathsValidator.validate(null));
        assertDoesNotThrow(() -> PublicPathsValidator.validate(List.of()));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/v1/auth/partner/callback", "/v1/auth/webhooks/**", "/v1/auth/verify-email-v2/{token}",
            "/oauth/custom-token", "/.well-known/security.txt", "/oauth2/partner/**"})
    void narrowPathsInsideTheHandledUrlSpaceAreAccepted(String path) {
        assertDoesNotThrow(() -> PublicPathsValidator.validate(List.of(path)));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/**", "/*", "/v1/auth/**", "/v1/auth/*", "/v1/auth/admin", "/v1/auth/admin/**", "/v1/auth/accounts/u1", "/v1/auth/accounts/**",
            "/v1/auth/sessions/**", "/v1/auth/accounts/*", "/v1/auth/accounts/{id}/factors", "/v1/auth/notifications/**", "/v1/auth/admin/clients/**",
            "/v1/auth/ad*",                       // wildcard inside a segment still covers /v1/auth/admin
            "/v1/auth/{section}/users",           // capture variable covers /v1/auth/admin/users
            "/v1/auth/{*rest}"})                  // capture-the-rest covers everything under /auth
    void patternsThatWouldOpenProtectedEndpointsAreRejected(String path) {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> PublicPathsValidator.validate(List.of(path)));
        assertTrue(e.getMessage().contains("tsk.auth.security.public-paths"), e.getMessage());
        assertTrue(e.getMessage().contains(path), "message should name the offending entry: " + e.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/health", "/metrics", "/public/**", "/api/orders", "/authx/thing"})
    void pathsOutsideTheChainsUrlSpaceAreRejectedBecauseTheyWouldDoNothing(String path) {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> PublicPathsValidator.validate(List.of(path)));
        assertTrue(e.getMessage().contains("outside"), e.getMessage());
    }

    @Test
    void blankNullAndMalformedEntriesAreRejected() {
        assertThrows(IllegalStateException.class, () -> PublicPathsValidator.validate(List.of(" ")));
        assertThrows(IllegalStateException.class, () -> PublicPathsValidator.validate(Arrays.asList("/v1/auth/ok", null)));
        assertThrows(IllegalStateException.class, () -> PublicPathsValidator.validate(List.of("auth/no-leading-slash")));
        assertThrows(IllegalStateException.class, () -> PublicPathsValidator.validate(List.of("/v1/auth/**/bad/**")));
    }

    @Test
    void oneBadEntryAmongGoodOnesFailsTheWholeList() {
        assertThrows(IllegalStateException.class,
                () -> PublicPathsValidator.validate(List.of("/v1/auth/partner/callback", "/v1/auth/**")));
    }
}
