package dev.tsk.auth.spring.security;

import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ApiKeyCallersTest {

    @Test
    void onlyAPrincipalWithScopesIsAnApiKey() {
        assertThat(ApiKeyCallers.is(UsernamePasswordAuthenticationToken.authenticated("u1", null,
                AuthorityUtils.createAuthorityList("ROLE_USER", "SCOPE_doc:read")))).isTrue();
        assertThat(ApiKeyCallers.is(UsernamePasswordAuthenticationToken.authenticated("u1", null,
                AuthorityUtils.createAuthorityList("ROLE_USER")))).isFalse();
        GrantedAuthority nameless = () -> null;
        assertThat(ApiKeyCallers.is(UsernamePasswordAuthenticationToken.authenticated("u1", null, List.of(nameless)))).isFalse();
        assertThat(ApiKeyCallers.is(() -> "u1")).as("not an Authentication").isFalse();
        assertThat(ApiKeyCallers.is(null)).isFalse();
    }
}
