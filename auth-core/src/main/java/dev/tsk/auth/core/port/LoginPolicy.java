package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.BaseUser;

/**
 * The rules that apply to any login that is about to be given tokens, whichever way the person proved who they are
 * (password, PIN, a second factor, a social sign-in): the account's subscription, and the cap on concurrent sessions.
 * The credential flow and the social-login flow ask the same question here, so neither can be a way around the other.
 */
public interface LoginPolicy {

    /**
     * @param source    what the person signed in with (for the audit event), for example {@code PASSWORD} or {@code google}
     * @param ipAddress the client address, or null
     * @return why this login must not go ahead (a message fit to show the user), or null when it may
     */
    String blockedReason(BaseUser user, String source, String ipAddress);
}
