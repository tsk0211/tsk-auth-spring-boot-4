package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.core.api.ApiPaths;
import dev.tsk.auth.core.util.AuthCookies;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@code tsk.auth.cookie.*} is the single source for both cookies; an unset path follows the API base path. */
class CookiePathPropertiesTest {

    private static AuthCookies resolve(AuthProperties props, String basePath) {
        return new AuthApiBasicsConfiguration().tskAuthCookies(props, ApiPaths.of(basePath));
    }

    @Test
    void theConfiguredPathIsUsedExactly() {
        AuthProperties props = new AuthProperties();
        props.getCookie().setPath("/identity");
        props.getCookie().setSessionIdPath("/app");
        AuthCookies c = resolve(props, "/v1/auth");
        assertThat(c.refreshPath()).isEqualTo("/identity");
        assertThat(c.sessionIdPath()).isEqualTo("/app");
    }

    @Test
    void rootIsAcceptedWhenConfigured() {
        AuthProperties props = new AuthProperties();
        props.getCookie().setPath("/");
        assertThat(resolve(props, "/v1/auth").refreshPath()).isEqualTo("/");
    }

    @Test
    void anUnsetPathFollowsTheApiBasePath() {
        AuthCookies c = resolve(new AuthProperties(), "/api/identity/v2");
        assertThat(c.refreshPath()).isEqualTo("/api/identity/v2");
        assertThat(c.sessionIdPath()).as("session-id path unset: same as the refresh path").isEqualTo("/api/identity/v2");
    }

    @Test
    void aBlankPathCountsAsUnset() {
        AuthProperties props = new AuthProperties();
        props.getCookie().setPath("  ");
        props.getCookie().setSessionIdPath("");
        assertThat(resolve(props, "/v1/auth").refreshPath()).isEqualTo("/v1/auth");
    }

    @Test
    void theApiMountedAtTheRootGivesARootCookie() {
        assertThat(resolve(new AuthProperties(), "/").refreshPath()).isEqualTo("/");
    }

    @Test
    void theSessionIdPathCanBeWiderThanTheRefreshPath() {
        AuthProperties props = new AuthProperties();
        props.getCookie().setPath("/v1/auth");
        props.getCookie().setSessionIdPath("/");
        AuthCookies c = resolve(props, "/v1/auth");
        assertThat(c.setRefresh("x", 1)).contains("Path=/v1/auth;");
        assertThat(c.setSessionId("s", 1)).contains("Path=/;");
    }

    @Test
    void aBadConfiguredPathStopsStartupNamingTheProperty() {
        AuthProperties props = new AuthProperties();
        props.getCookie().setPath("v1/auth");
        assertThatThrownBy(() -> resolve(props, "/v1/auth"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("tsk.auth.cookie.path");
    }
}
