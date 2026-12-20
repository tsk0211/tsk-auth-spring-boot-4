package dev.tsk.auth.core.util;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AuthCookiesTest {

    private static AuthCookies cookies(String refreshPath, String sessionIdPath, boolean secure, String domain) {
        return new AuthCookies("_rf", "_sid", refreshPath, sessionIdPath, secure, "Strict", domain);
    }

    @Test
    void theRefreshCookieIsHttpOnlyAndScopedToItsOwnPath() {
        assertThat(cookies("/v1/auth", "/", true, null).setRefresh("kid1.abc-_9", 3600))
                .isEqualTo("_rf=kid1.abc-_9; Path=/v1/auth; HttpOnly; Max-Age=3600; SameSite=Strict; Secure");
    }

    @Test
    void theSessionIdCookieIsReadableByScriptAndHasItsOwnPath() {
        String header = cookies("/v1/auth", "/", true, null).setSessionId("abc-123_X", 3600);
        assertThat(header).isEqualTo("_sid=abc-123_X; Path=/; Max-Age=3600; SameSite=Strict; Secure");
        assertThat(header).doesNotContain("HttpOnly");
    }

    @Test
    void rootIsAValidPathWhenTheDeveloperChoosesIt() {
        AuthCookies c = cookies("/", "/", false, null);
        assertThat(c.setRefresh("x", 1)).contains("Path=/;").doesNotContain("Secure");
        assertThat(c.refreshPath()).isEqualTo("/");
    }

    @Test
    void clearingUsesTheSamePathSoTheBrowserActuallyRemovesIt() {
        AuthCookies c = cookies("/v1/auth", "/", true, "example.com");
        assertThat(c.clearRefresh()).isEqualTo("_rf=; Path=/v1/auth; Domain=example.com; HttpOnly; Max-Age=0; SameSite=Strict; Secure");
        assertThat(c.clearSessionId()).isEqualTo("_sid=; Path=/; Domain=example.com; Max-Age=0; SameSite=Strict; Secure");
    }

    @Test
    void aBlankDomainMeansNoDomainAttribute() {
        assertThat(cookies("/v1/auth", "/", true, "  ").setRefresh("x", 1)).doesNotContain("Domain");
    }

    @Test
    void sameSiteIsNormalisedAndAnUnknownValueStopsStartup() {
        assertThat(new AuthCookies("_rf", "_sid", "/", "/", true, "lax", null).setSessionId("a", 1)).contains("SameSite=Lax");
        assertThatThrownBy(() -> new AuthCookies("_rf", "_sid", "/", "/", true, "Sometimes", null))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("tsk.auth.cookie.same-site");
    }

    @Test
    void aPathThatCouldInjectAttributesOrIsNotAbsoluteStopsStartupNamingTheProperty() {
        for (String bad : new String[] {"v1/auth", "/v1/auth; Domain=evil.com", "/a b", "/a,b", "/a\r\nSet-Cookie: x=y", "", null}) {
            assertThatThrownBy(() -> cookies(bad, "/", true, null))
                    .as("refresh path: %s", bad).isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("tsk.auth.cookie.path");
            assertThatThrownBy(() -> cookies("/", bad, true, null))
                    .as("session-id path: %s", bad).isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("tsk.auth.cookie.session-id-path");
        }
    }

    @Test
    void aBadNameOrDomainStopsStartup() {
        assertThatThrownBy(() -> new AuthCookies("_r f", "_sid", "/", "/", true, "Strict", null))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("tsk.auth.cookie.name");
        assertThatThrownBy(() -> cookies("/", "/", true, "evil.com; Path=/"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("tsk.auth.cookie.domain");
    }

    @Test
    void valuesThatCouldInjectAttributesOrHeadersAreRefused() {
        AuthCookies c = cookies("/v1/auth", "/", true, null);
        assertThatThrownBy(() -> c.setSessionId("a; Path=/evil", 1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> c.setSessionId("a\r\nSet-Cookie: x=y", 1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> c.setSessionId(null, 1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> c.setSessionId("", 1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> c.setRefresh("a; Path=/evil", 1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> c.setRefresh("a\r\nSet-Cookie: x=y", 1)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> c.setRefresh(null, 1)).isInstanceOf(IllegalArgumentException.class);
    }
}
