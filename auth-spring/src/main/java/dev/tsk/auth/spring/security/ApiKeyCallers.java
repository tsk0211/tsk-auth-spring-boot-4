package dev.tsk.auth.spring.security;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;

import java.security.Principal;

/**
 * Tells an API-key caller from a person. A key authenticates as its owner (the principal name is the owner's user id)
 * with one {@code SCOPE_} authority per scope, and nothing else gives a caller such an authority.
 *
 * <p>That is the whole reason this exists: the account routes only ask "is the path id the caller's own?", and for a
 * key the answer is yes. Without this check a key scoped to {@code data:read} could delete its owner's account, set
 * a password, enroll its own second factor or end every session. A key is for calling an application's API, so
 * managing the account behind it is for the person.
 */
public final class ApiKeyCallers {

    private static final String SCOPE_PREFIX = "SCOPE_";

    private ApiKeyCallers() {}

    public static boolean is(Principal caller) {
        if (!(caller instanceof Authentication authentication)) return false;
        for (GrantedAuthority authority : authentication.getAuthorities()) {
            String name = authority.getAuthority();
            if (name != null && name.startsWith(SCOPE_PREFIX)) return true;
        }
        return false;
    }
}
