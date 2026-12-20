package dev.tsk.auth.core.api;

import java.security.Principal;

/**
 * The one rule behind every {@code /accounts/{id}/...} route: the id in the path must be the caller's own.
 * A route that skips it would let any signed-in user reach another account, so every controller under
 * {@code /accounts/{id}} asks this first and turns the answer into 401 / 403.
 */
public final class AccountAccess {

    public enum Decision { ALLOWED, UNAUTHENTICATED, FORBIDDEN }

    private AccountAccess() {}

    public static Decision check(String pathId, Principal caller) {
        if (caller == null || caller.getName() == null) return Decision.UNAUTHENTICATED;
        if (pathId == null || !pathId.equals(caller.getName())) return Decision.FORBIDDEN;
        return Decision.ALLOWED;
    }
}
