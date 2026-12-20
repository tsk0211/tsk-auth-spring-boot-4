package dev.tsk.auth.downstream;

import org.springframework.security.core.AuthenticatedPrincipal;
import org.springframework.security.core.GrantedAuthority;

import java.util.Collection;
import java.util.List;

/**
 * Implements {@link AuthenticatedPrincipal} so {@code Authentication.getName()} returns the
 * clean userId — without this, Spring Security falls back to the record's {@code toString()}.
 */
public record JwtAuthenticatedUser(
        String userId,
        String email,
        String role,
        List<String> permissions,
        Collection<? extends GrantedAuthority> authorities) implements AuthenticatedPrincipal {

    @Override
    public String getName() {
        return userId;
    }
}
