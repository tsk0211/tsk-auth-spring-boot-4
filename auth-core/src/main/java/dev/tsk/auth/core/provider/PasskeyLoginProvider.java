package dev.tsk.auth.core.provider;

import java.util.Map;
import java.util.Optional;

/**
 * Sign-in with a passkey alone: no username or password first. The browser offers the person's discoverable
 * credentials for this site, the person unlocks one (fingerprint, face or PIN), and the signed answer names the
 * account through its user handle.
 *
 * <p>The orchestrator keeps {@link Challenge#request()} on the login's server-side state and hands it back to
 * {@link #finish} exactly once. An implementation verifies the signature, challenge, origin, user verification and
 * signature counter; it never trusts the account the answer claims until all of those pass.
 */
public interface PasskeyLoginProvider {

    /** Type recorded on the login and in sign-in events. */
    String TYPE = "PASSKEY";

    /**
     * Starts a sign-in with an empty allowed-credentials list, so the browser offers every passkey it holds for
     * this site.
     */
    Challenge start();

    /**
     * @param request   {@link Challenge#request()} of the same login, as stored
     * @param assertion the browser's {@code navigator.credentials.get} answer as JSON
     * @return the id of the account the passkey belongs to, or empty when anything does not verify
     */
    Optional<String> finish(String request, String assertion);

    /**
     * @param publicKey the options for {@code navigator.credentials.get}, sent to the browser
     * @param request   the same request in the provider's own form, kept on the server only
     */
    record Challenge(Map<String, Object> publicKey, String request) { }
}
