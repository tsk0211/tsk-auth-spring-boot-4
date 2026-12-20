package dev.tsk.auth.core.audit;

/**
 * What is known about the caller of the request being served: filled in on the request's own thread (it is cheap), so the
 * audit trail can write the entry later on another thread without losing who it was.
 */
public record AuditCaller(String actorId, String actorType, String ipAddress, String userAgent, String requestId,
                          String sessionId) {

    public static final AuditCaller NONE = new AuditCaller(null, null, null, null, null, null);

    /** Supplies the current caller; outside a request it answers {@link #NONE}. */
    @FunctionalInterface
    public interface Source {
        AuditCaller current();
    }
}
