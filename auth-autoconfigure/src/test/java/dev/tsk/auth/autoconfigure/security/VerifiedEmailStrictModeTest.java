package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.TokenService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.servlet.HandlerExceptionResolver;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** tsk.auth.security.require-verified-email: who is refused, where, and what everyone else still sees. */
class VerifiedEmailStrictModeTest {

    @AfterEach
    void clear() { SecurityContextHolder.clearContext(); }

    private static Map<String, Object> user(Object emailVerified) {
        Map<String, Object> c = new HashMap<>();
        c.put("sub", "u1");
        c.put("role", "USER");
        if (emailVerified != null) c.put("email_verified", emailVerified);
        return c;
    }

    // ── the policy itself ─────────────────────────────────────────────────────

    @Test
    void offByDefaultNothingIsBlocked() {
        VerifiedEmailPolicy off = VerifiedEmailPolicy.off();
        assertThat(off.blocks("/v1/auth/sessions", user(false))).isFalse();
        assertThat(new VerifiedEmailPolicy(false, List.of()).blocks("/v1/auth/sessions", user(null))).isFalse();
    }

    @Test
    void strictModeBlocksFalseMissingAndNonBooleanButNotTrue() {
        VerifiedEmailPolicy p = new VerifiedEmailPolicy(true, List.of());
        assertThat(p.blocks("/v1/auth/sessions", user(false))).isTrue();
        assertThat(p.blocks("/v1/auth/sessions", user(null))).isTrue();
        assertThat(p.blocks("/v1/auth/sessions", user("true"))).isTrue();      // a string is not a verification
        assertThat(p.blocks("/v1/auth/sessions", user(true))).isFalse();
    }

    @Test
    void thePathsNeededToBecomeVerifiedStayOpen() {
        VerifiedEmailPolicy p = new VerifiedEmailPolicy(true, List.of());
        List<String[]> open = List.of(
                new String[] {"POST", "/v1/auth/verifications/confirmations"}, new String[] {"POST", "/v1/auth/verifications"},
                new String[] {"POST", "/v1/auth/sessions/SE1/tokens"},                   // refresh
                new String[] {"DELETE", "/v1/auth/sessions"}, new String[] {"DELETE", "/v1/auth/sessions/SE1"},   // leave
                new String[] {"GET", "/v1/auth/accounts/u1"}, new String[] {"PUT", "/v1/auth/accounts/u1/password"},
                new String[] {"PUT", "/v1/auth/accounts/u1/email"}, new String[] {"POST", "/v1/auth/accounts/u1/credentials"});
        for (String[] r : open) {
            assertThat(p.blocks(r[0], r[1], user(false))).as(r[0] + " " + r[1]).isFalse();
        }
        List<String[]> shut = List.of(
                new String[] {"GET", "/v1/auth/sessions"}, new String[] {"GET", "/v1/auth/sessions/SE1"},   // listing is not leaving
                new String[] {"POST", "/v1/auth/sessions/SE1/factors"},
                new String[] {"GET", "/v1/auth/accounts/u1/apikeys"}, new String[] {"POST", "/v1/auth/accounts/u1/factors"},
                new String[] {"GET", "/v1/auth/notifications/preferences"}, new String[] {"GET", "/v1/auth/admin/users"},
                new String[] {"GET", "/v1/auth/accountsx"}, new String[] {"GET", "/v1/auth/verificationsx"});
        for (String[] r : shut) {
            assertThat(p.blocks(r[0], r[1], user(false))).as(r[0] + " " + r[1]).isTrue();
        }
        // a method-less check never matches a method-bound exemption
        assertThat(p.blocks("/v1/auth/sessions", user(false))).isTrue();
    }

    @Test
    void extraExemptPathsAreAddedToTheBuiltInOnes() {
        VerifiedEmailPolicy p = new VerifiedEmailPolicy(true, List.of("/v1/auth/sessions", " ", "/v1/auth/help/**"));
        assertThat(p.blocks("/v1/auth/sessions", user(false))).isFalse();
        assertThat(p.blocks("/v1/auth/help/faq", user(false))).isFalse();
        assertThat(p.blocks("/v1/auth/accounts/u1/apikeys", user(false))).isTrue();
        assertThat(p.blocks("DELETE", "/v1/auth/sessions", user(false))).isFalse();
    }

    @Test
    void machineTokensAreNeverBlocked() {
        Map<String, Object> machine = new HashMap<>();
        machine.put("sub", "client:svc");
        machine.put("grant_type", "client_credentials");
        assertThat(new VerifiedEmailPolicy(true, List.of()).blocks("/v1/auth/api-keys", machine)).isFalse();
    }

    @Test
    void anUnknownPathIsBlockedRatherThanWaved() {
        assertThat(new VerifiedEmailPolicy(true, List.of()).blocks(null, user(false))).isTrue();
    }

    // ── through the real filter ───────────────────────────────────────────────

    private record Run(MockHttpServletResponse response, FilterChain chain, HandlerExceptionResolver resolver) {}

    private Run run(VerifiedEmailPolicy policy, Map<String, Object> claims, String path, String contextPath) throws Exception {
        TokenService tokens = mock(TokenService.class);
        when(tokens.validateAccessToken(any())).thenReturn(claims);
        HandlerExceptionResolver resolver = mock(HandlerExceptionResolver.class);
        JwtAuthFilter filter = new JwtAuthFilter(tokens, resolver, policy);
        MockHttpServletRequest req = new MockHttpServletRequest("GET", contextPath + path);
        req.setContextPath(contextPath);
        req.addHeader("Authorization", "Bearer t");
        MockHttpServletResponse res = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);
        filter.doFilterInternal(req, res, chain);
        return new Run(res, chain, resolver);
    }

    @Test
    void anUnverifiedUserOnAProtectedPathIsRefusedAndNeverAuthenticated() throws Exception {
        Run r = run(new VerifiedEmailPolicy(true, List.of()), user(false), "/v1/auth/sessions", "");
        verify(r.resolver()).resolveException(any(HttpServletRequest.class), any(HttpServletResponse.class), isNull(),
                org.mockito.ArgumentMatchers.isA(EmailNotVerifiedException.class));
        verify(r.chain(), never()).doFilter(any(), any());
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void anUnverifiedUserOnAnExemptPathPassesAndIsAuthenticated() throws Exception {
        Run r = run(new VerifiedEmailPolicy(true, List.of()), user(false), "/v1/auth/accounts/u1", "");
        verify(r.chain()).doFilter(any(), any());
        assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("u1");
    }

    @Test
    void aVerifiedUserPassesEverywhereAndGetsTheAuthority() throws Exception {
        Run r = run(new VerifiedEmailPolicy(true, List.of()), user(true), "/v1/auth/sessions", "");
        verify(r.chain()).doFilter(any(), any());
        assertThat(SecurityContextHolder.getContext().getAuthentication().getAuthorities())
                .extracting(Object::toString).contains("EMAIL_VERIFIED");
    }

    @Test
    void theContextPathDoesNotHideAProtectedPathOrBreakAnExemptOne() throws Exception {
        Run blocked = run(new VerifiedEmailPolicy(true, List.of()), user(false), "/v1/auth/sessions", "/app");
        verify(blocked.chain(), never()).doFilter(any(), any());
        SecurityContextHolder.clearContext();
        Run open = run(new VerifiedEmailPolicy(true, List.of()), user(false), "/v1/auth/accounts/u1", "/app");
        verify(open.chain()).doFilter(any(), any());
    }

    @Test
    void withTheFeatureOffAnUnverifiedUserIsUnaffected() throws Exception {
        Run r = run(VerifiedEmailPolicy.off(), user(false), "/v1/auth/sessions", "");
        verify(r.chain()).doFilter(any(), any());
    }

    // ── the response the client sees ──────────────────────────────────────────

    @Test
    void theClientGets403WithAStableCodeAndARequestId() {
        MockHttpServletResponse res = new MockHttpServletResponse();
        var resp = new AuthorizationExceptionAdvice().handleEmailNotVerified(new MockHttpServletRequest(), res);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(resp.getBody()).containsEntry("code", "EMAIL_NOT_VERIFIED").containsEntry("success", false)
                .containsKey("requestId").doesNotContainKey("permission");
        assertThat(res.getHeader("X-Request-Id")).isEqualTo(resp.getBody().get("requestId"));
    }
}
