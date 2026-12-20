package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.TokenService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.servlet.HandlerExceptionResolver;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Regression for the multi-role JWT collapse bug: a user holding more than one GLOBAL-scope role
 * must get one ROLE_* authority per role, not just the first one found.
 */
class JwtAuthFilterTest {

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    private JwtAuthFilter filterWithClaims(Map<String, Object> claims) throws Exception {
        TokenService tokenService = mock(TokenService.class);
        when(tokenService.validateAccessToken(any())).thenReturn(claims);
        HandlerExceptionResolver resolver = mock(HandlerExceptionResolver.class);
        return new JwtAuthFilter(tokenService, resolver);
    }

    private void runFilter(JwtAuthFilter filter) throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);
        FilterChain chain = mock(FilterChain.class);
        when(request.getHeader("Authorization")).thenReturn("Bearer test-token");

        filter.doFilterInternal(request, response, chain);
    }

    @Test
    void multipleRolesClaim_producesOneAuthorityPerRole() throws Exception {
        Map<String, Object> claims = Map.of(
                "sub", "user-1",
                "roles", List.of("ADMIN", "BILLING_MANAGER"),
                "permissions", List.of("identity:user-read")
        );
        runFilter(filterWithClaims(claims));

        List<? extends GrantedAuthority> authorities =
                List.copyOf(SecurityContextHolder.getContext().getAuthentication().getAuthorities());
        List<String> authorityNames = authorities.stream().map(GrantedAuthority::getAuthority).toList();

        assertThat(authorityNames).contains("ROLE_ADMIN", "ROLE_BILLING_MANAGER", "identity:user-read");
    }

    @Test
    void singularRoleClaim_stillWorks_forTokensWithoutRolesList() throws Exception {
        Map<String, Object> claims = Map.of(
                "sub", "user-1",
                "role", "ADMIN",
                "permissions", List.of()
        );
        runFilter(filterWithClaims(claims));

        List<String> authorityNames = SecurityContextHolder.getContext().getAuthentication().getAuthorities()
                .stream().map(GrantedAuthority::getAuthority).toList();

        assertThat(authorityNames).containsExactly("ROLE_ADMIN");
    }

    @Test
    void anApiKeyInTheBearerHeader_isLeftToTheApiKeyFilter_notRejectedAsAnInvalidJwt() throws Exception {
        TokenService tokenService = mock(TokenService.class);
        when(tokenService.validateAccessToken(any())).thenThrow(new io.jsonwebtoken.MalformedJwtException("not a jwt"));
        HandlerExceptionResolver resolver = mock(HandlerExceptionResolver.class);
        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);
        FilterChain chain = mock(FilterChain.class);
        when(request.getHeader("Authorization")).thenReturn("Bearer tsk_ak_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef");

        new JwtAuthFilter(tokenService, resolver).doFilterInternal(request, response, chain);

        // The JWT filter runs before the API-key filter in the chain: answering 401 here would make
        // "Authorization: Bearer tsk_ak_..." (the documented form) unusable.
        org.mockito.Mockito.verify(tokenService, org.mockito.Mockito.never()).validateAccessToken(any());
        org.mockito.Mockito.verify(resolver, org.mockito.Mockito.never()).resolveException(any(), any(), any(), any());
        org.mockito.Mockito.verify(chain).doFilter(request, response);
    }

    private List<String> authoritiesFor(Map<String, Object> claims) throws Exception {
        runFilter(filterWithClaims(claims));
        return SecurityContextHolder.getContext().getAuthentication().getAuthorities()
                .stream().map(GrantedAuthority::getAuthority).toList();
    }

    @Test
    void verifiedEmailClaim_becomesTheEmailVerifiedAuthority() throws Exception {
        assertThat(authoritiesFor(Map.of("sub", "u1", "role", "USER", "email_verified", true)))
                .contains("EMAIL_VERIFIED").doesNotContain("PHONE_VERIFIED");
    }

    @Test
    void verifiedPhoneClaim_becomesThePhoneVerifiedAuthority() throws Exception {
        assertThat(authoritiesFor(Map.of("sub", "u1", "role", "USER", "phone_number_verified", true)))
                .contains("PHONE_VERIFIED").doesNotContain("EMAIL_VERIFIED");
    }

    @Test
    void falseMissingOrNonBooleanClaims_giveNoVerifiedAuthority() throws Exception {
        assertThat(authoritiesFor(Map.of("sub", "u1", "role", "USER", "email_verified", false))).doesNotContain("EMAIL_VERIFIED");
        SecurityContextHolder.clearContext();
        assertThat(authoritiesFor(Map.of("sub", "u1", "role", "USER"))).doesNotContain("EMAIL_VERIFIED");
        SecurityContextHolder.clearContext();
        // a forged-looking string must not count: only a real boolean true does
        assertThat(authoritiesFor(Map.of("sub", "u1", "role", "USER", "email_verified", "true"))).doesNotContain("EMAIL_VERIFIED");
    }
}
