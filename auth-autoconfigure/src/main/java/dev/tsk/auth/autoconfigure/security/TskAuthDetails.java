package dev.tsk.auth.autoconfigure.security;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.WebAuthenticationDetails;

import java.security.Principal;

/**
 * The request details of an authenticated caller, plus the id of the session the access token belongs to (its
 * {@code sid} claim). Lets the sessions API know "this device" without a client-supplied parameter.
 */
public class TskAuthDetails extends WebAuthenticationDetails implements dev.tsk.auth.spring.security.SessionDetails {

    private final String sessionId;

    public TskAuthDetails(HttpServletRequest request, String sessionId) {
        super(request);
        this.sessionId = sessionId;
    }

    /** The caller's session id, or null for a token without one (machine tokens, older tokens). */
    @Override
    public String getSessionId() { return sessionId; }

    /** The session id of {@code caller}, or null if it is not a tsk-auth authentication or has none. */
    public static String sessionIdOf(Principal caller) {
        if (caller instanceof Authentication a && a.getDetails() instanceof TskAuthDetails d) return d.getSessionId();
        return null;
    }
}
