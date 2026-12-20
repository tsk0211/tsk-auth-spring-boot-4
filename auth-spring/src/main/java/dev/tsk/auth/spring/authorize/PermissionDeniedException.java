package dev.tsk.auth.spring.authorize;

import org.springframework.security.access.AccessDeniedException;

/**
 * Thrown by {@link AuthorizeAspect} when the policy engine denies a permission. It is still an
 * {@link AccessDeniedException} (so Spring Security and any existing handler treat it exactly as before),
 * but carries what an error handler needs:
 *
 * <ul>
 *   <li>{@link #permission()} — the {@code resource:action} that was required. Safe to show the client:
 *       it tells them what to ask for and reveals nothing about the decision.</li>
 *   <li>{@link #reasonCode()} — the engine's internal reason ({@code NO_ROLE_PERMISSION},
 *       {@code EXPLICIT_DENY}, {@code ATTRIBUTE_CONDITION_FAILED}, ...). <b>Server-side only</b>: it can
 *       reveal policy structure or whether a resource exists, so it belongs in logs, never in a response.</li>
 * </ul>
 */
public class PermissionDeniedException extends AccessDeniedException {

    private final String permission;
    private final String reasonCode;

    public PermissionDeniedException(String permission, String reasonCode) {
        super("Denied: " + reasonCode);
        this.permission = permission;
        this.reasonCode = reasonCode;
    }

    /** The permission that was required, as {@code resource:action}. */
    public String permission() { return permission; }

    /** The policy engine's internal reason. Log it; do not return it to clients. */
    public String reasonCode() { return reasonCode; }
}
