package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.spring.security.ApiKeyCallers;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * An API key authenticates as its owner, so "is the path id the caller's own?" is true for it. The account routes must
 * still refuse it: a key scoped to read some data must not be able to delete the account behind it.
 */
class ApiKeyCallersAccountGuardTest {

    private static UsernamePasswordAuthenticationToken person(String id) {
        return new UsernamePasswordAuthenticationToken(id, null, List.of(new SimpleGrantedAuthority("ROLE_USER")));
    }

    private static UsernamePasswordAuthenticationToken apiKeyOf(String id, String scope) {
        return new UsernamePasswordAuthenticationToken(id, null, List.of(new SimpleGrantedAuthority("SCOPE_" + scope)));
    }

    @Test
    @DisplayName("a person with SCOPE-less authorities is not an API key; a SCOPE_ authority marks one")
    void recognisesKeys() {
        assertThat(ApiKeyCallers.is(person("u1"))).isFalse();
        assertThat(ApiKeyCallers.is(apiKeyOf("u1", "data:read"))).isTrue();
        assertThat(ApiKeyCallers.is(apiKeyOf("u1", "all"))).isTrue();
        assertThat(ApiKeyCallers.is(apiKeyOf("u1", "none"))).isTrue();
        assertThat(ApiKeyCallers.is(null)).isFalse();
    }

    @Test
    @DisplayName("the account guard lets the owner in and refuses their API key")
    void accountGuard() {
        assertThat(AccountOwnership.deny("u1", person("u1"))).isNull();

        ResponseEntity<?> refused = AccountOwnership.deny("u1", apiKeyOf("u1", "data:read"));
        assertThat(refused).isNotNull();
        assertThat(refused.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    @DisplayName("the other guard answers are unchanged: no caller is 401, someone else's account is 403")
    void otherAnswersUnchanged() {
        assertThat(AccountOwnership.deny("u1", null).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(AccountOwnership.deny("u2", person("u1")).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }
}
