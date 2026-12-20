package dev.tsk.auth.core.port;

import jakarta.servlet.Filter;

/**
 * Marker interface for security filters provided by tsk-auth modules.
 *
 * auth-autoconfigure wires any TskAuthFilter beans into the security chain
 * without a compile-time dependency on the concrete filter class. This lets
 * optional modules (e.g. auth-provider-m2m) register their filters without
 * requiring auth-autoconfigure to import their types directly.
 */
public interface TskAuthFilter extends Filter {
}
