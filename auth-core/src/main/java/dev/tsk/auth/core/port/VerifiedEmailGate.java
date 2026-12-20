package dev.tsk.auth.core.port;

/**
 * Asks whether a request made by a user's API key must be refused because the key owner's email is not verified
 * (strict mode, {@code tsk.auth.security.require-verified-email}). A JWT carries the verified claim itself; an API key
 * does not, so the owner is looked up. Implemented by auth-autoconfigure; absent, API keys are never refused for this.
 */
public interface VerifiedEmailGate {

    boolean blocks(String userId, String method, String path);
}
