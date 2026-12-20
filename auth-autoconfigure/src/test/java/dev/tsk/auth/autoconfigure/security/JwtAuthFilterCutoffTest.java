package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.TokenCutoffStore;
import dev.tsk.auth.core.port.TokenService;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.servlet.HandlerExceptionResolver;

import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** A revoked user's already-issued access token is refused with a 401 on the very next request. */
class JwtAuthFilterCutoffTest {

    @AfterEach
    void clear() { SecurityContextHolder.clearContext(); }

    private final HandlerExceptionResolver resolver = mock(HandlerExceptionResolver.class);
    private final FilterChain chain = mock(FilterChain.class);
    private final Instant issued = Instant.parse("2026-10-02T10:00:00Z");

    private Map<String, Object> claims(Instant iat) {
        Map<String, Object> c = new HashMap<>();
        c.put("sub", "u1");
        c.put("roles", List.of("USER"));
        c.put("email_verified", true);
        c.put("iat", Date.from(iat));
        return c;
    }

    private JwtAuthFilter filter(Map<String, Object> claims, Instant cutoff) throws Exception {
        TokenService tokens = mock(TokenService.class);
        when(tokens.validateAccessToken(any())).thenReturn(claims);
        TokenCutoffStore store = new TokenCutoffStore() {
            @Override public Optional<Instant> findCutoff(String userId) { return Optional.ofNullable(cutoff); }
            @Override public void setCutoff(String userId, Instant c) { }
        };
        return new JwtAuthFilter(tokens, resolver, VerifiedEmailPolicy.off(), new TokenCutoffPolicy(store, Clock.systemUTC()));
    }

    private void run(JwtAuthFilter filter) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/v1/auth/sessions");
        request.addHeader("Authorization", "Bearer t");
        filter.doFilterInternal(request, new MockHttpServletResponse(), chain);
    }

    @Test
    void aTokenIssuedBeforeTheCutoffIsRefusedAs401() throws Exception {
        run(filter(claims(issued), issued.plusSeconds(60)));
        verify(resolver).resolveException(any(), any(), isNull(), any(InvalidTokenException.class));
        verify(chain, never()).doFilter(any(), any());
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void aTokenIssuedAfterTheCutoffWorks() throws Exception {
        run(filter(claims(issued.plusSeconds(120)), issued.plusSeconds(60)));
        verify(chain).doFilter(any(), any());
        assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("u1");
    }

    @Test
    void noCutoffMeansNoChange() throws Exception {
        run(filter(claims(issued), null));
        verify(chain).doFilter(any(), any());
    }

    @Test
    void machineTokensAreNotSubjectToIt() throws Exception {
        Map<String, Object> c = claims(issued);
        c.put("grant_type", "client_credentials");
        run(filter(c, issued.plusSeconds(60)));
        verify(chain).doFilter(any(), any());
    }

    @Test
    void theOlderConstructorsKeepWorkingWithoutACutoff() throws Exception {
        TokenService tokens = mock(TokenService.class);
        when(tokens.validateAccessToken(any())).thenReturn(claims(issued));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/v1/auth/sessions");
        request.addHeader("Authorization", "Bearer t");
        new JwtAuthFilter(tokens, resolver).doFilterInternal(request, new MockHttpServletResponse(), chain);
        verify(chain).doFilter(any(), any());
    }
}
