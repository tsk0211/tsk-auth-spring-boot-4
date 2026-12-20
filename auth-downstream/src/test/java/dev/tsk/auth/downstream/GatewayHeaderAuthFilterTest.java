package dev.tsk.auth.downstream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetails;

import static org.assertj.core.api.Assertions.assertThat;

class GatewayHeaderAuthFilterTest {

    private final GatewayHeaderAuthFilter filter = new GatewayHeaderAuthFilter();

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    private Authentication filterWith(String userId, String globalRoles) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setRemoteAddr("10.0.0.7");
        if (userId != null) request.addHeader("X-User-Id", userId);
        if (globalRoles != null) request.addHeader("X-User-Global-Roles", globalRoles);
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).as("the request always continues down the chain").isSameAs(request);
        return SecurityContextHolder.getContext().getAuthentication();
    }

    @Test
    void withoutTheUserHeaderTheRequestStaysAnonymous() throws Exception {
        assertThat(filterWith(null, "ADMIN")).isNull();
    }

    @Test
    void aBlankUserHeaderIsTreatedAsMissing() throws Exception {
        assertThat(filterWith("   ", "ADMIN")).isNull();
    }

    @Test
    void theGatewayUserBecomesTheAuthenticatedPrincipalWithRoleAuthorities() throws Exception {
        Authentication auth = filterWith("user-42", " ADMIN, ,USER ");

        assertThat(auth.isAuthenticated()).isTrue();
        assertThat(auth.getName()).isEqualTo("user-42");
        assertThat(auth.getAuthorities()).extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_ADMIN", "ROLE_USER");
        assertThat(auth.getDetails()).isInstanceOfSatisfying(WebAuthenticationDetails.class,
                details -> assertThat(details.getRemoteAddress()).isEqualTo("10.0.0.7"));

        JwtAuthenticatedUser user = (JwtAuthenticatedUser) auth.getPrincipal();
        assertThat(user.userId()).isEqualTo("user-42");
        assertThat(user.role()).as("the first global role is the primary one").isEqualTo("ADMIN");
        assertThat(user.email()).isNull();
        assertThat(user.permissions()).as("roles are never expanded into permissions here").isEmpty();
    }

    @Test
    void aUserWithoutGlobalRolesIsAuthenticatedWithNoAuthorities() throws Exception {
        Authentication auth = filterWith("user-7", null);

        assertThat(auth.getName()).isEqualTo("user-7");
        assertThat(auth.getAuthorities()).isEmpty();
        assertThat(((JwtAuthenticatedUser) auth.getPrincipal()).role()).isNull();
    }

    @Test
    void aBlankRolesHeaderGivesNoAuthorities() throws Exception {
        assertThat(filterWith("user-7", "  ").getAuthorities()).isEmpty();
    }
}
