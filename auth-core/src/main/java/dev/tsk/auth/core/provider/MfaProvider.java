package dev.tsk.auth.core.provider;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;

import java.util.Map;

/**
 * Strategy interface for one kind of second factor (TOTP, EMAIL, WEBAUTHN, SMS, or a custom one).
 *
 * <p>MFA is separate from primary auth: it runs after primary succeeds. A provider holds no state of
 * its own. Everything per user lives in a {@link Factor} record, passed in on every call; anything
 * secret the provider puts in {@link Factor#getData()} it must encrypt itself first.
 *
 * <p><b>Enrolment</b> is two calls on a PENDING factor: {@link #beginEnrollment} fills the factor and
 * returns what the client needs to prove possession; {@link #confirmEnrollment} checks the proof. The
 * {@code FactorService} stores and activates the factor; the provider only fills and judges it.
 *
 * <p><b>Login</b> is {@link #issueChallenge} (send a code, build WebAuthn options) then {@link #verify}.
 */
public interface MfaProvider {

    /** Unique type name stored in {@code Factor.type} and sent by clients: TOTP, EMAIL, WEBAUTHN, SMS. */
    String mfaType();

    /**
     * First enrolment step. Fill {@code factor.data} (and {@code label} if empty) and return the setup
     * data for the client (TOTP: secret and QR uri; EMAIL: nothing, a code was sent; WEBAUTHN: creation
     * options). The returned map is shown once and never stored in clear.
     *
     * @param request type-specific input from the client (EMAIL: optional {@code address}; SMS: {@code phone})
     */
    Map<String, Object> beginEnrollment(BaseUser user, Factor factor, Map<String, String> request);

    /**
     * Second enrolment step: does {@code proof} (a code, or a WebAuthn attestation as JSON) prove the user
     * holds this factor? May update {@code factor.data} / {@code counter} (they are saved when this
     * returns true).
     */
    boolean confirmEnrollment(BaseUser user, Factor factor, String proof);

    /**
     * Issues a login challenge for this factor (send the code, produce assertion options). Returns what
     * the client needs to answer it; an empty map when there is nothing to hand over (TOTP).
     *
     * @param stateId the login state, to bind a sent code to this login attempt
     */
    /**
     * True when issuing a challenge or starting enrolment sends a message that costs something (an SMS, an email). Those are
     * capped per user, see {@code FactorService#setSendLimit}: someone with a session or a password could otherwise have
     * the server send as many as they like, to a number they choose.
     */
    default boolean sendsMessages() {
        return false;
    }

    default Map<String, Object> issueChallenge(BaseUser user, Factor factor, String stateId) {
        return Map.of();
    }

    /**
     * Checks the user's answer against this factor at login (or as step-up before a sensitive change).
     * Must be replay safe and constant time where a secret is compared.
     *
     * @param stateId the login state; {@code null} outside the login flow (step-up)
     */
    boolean verify(BaseUser user, Factor factor, String code, String stateId);
}
