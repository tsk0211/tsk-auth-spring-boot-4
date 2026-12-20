package dev.tsk.auth.spring.security;

/**
 * Implemented by the authentication details of a signed-in caller that knows which session it belongs to, so code that only
 * needs the session id (the audit trail) does not have to depend on the module that authenticated the request.
 */
public interface SessionDetails {

    /** The caller's session id, or null for a token without one (machine tokens, older tokens). */
    String getSessionId();
}
