package dev.tsk.auth.core.api;

/**
 * Where a request's id lives, so the code that answers an error and the code that writes the audit trail name the same id:
 * the id a client is shown can be found in the audit entries.
 */
public final class RequestIds {

    /** The header a client may send (when well formed) and always receives. */
    public static final String HEADER = "X-Request-Id";

    /** The request attribute that holds the id once one has been worked out. */
    public static final String ATTRIBUTE = "tsk.auth.requestId";

    private RequestIds() {}
}
