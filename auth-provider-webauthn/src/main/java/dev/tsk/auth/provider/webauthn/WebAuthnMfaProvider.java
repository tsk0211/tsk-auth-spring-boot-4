package dev.tsk.auth.provider.webauthn;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.AuthenticatorAssertionResponse;
import com.yubico.webauthn.data.AuthenticatorAttestationResponse;
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria;
import com.yubico.webauthn.data.ClientAssertionExtensionOutputs;
import com.yubico.webauthn.data.ClientRegistrationExtensionOutputs;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserIdentity;
import com.yubico.webauthn.data.UserVerificationRequirement;
import com.yubico.webauthn.exception.AssertionFailedException;
import com.yubico.webauthn.exception.RegistrationFailedException;
import dev.tsk.auth.core.mfa.FactorException;
import dev.tsk.auth.core.mfa.FactorException.Reason;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.provider.MfaProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Security keys and passkeys (WebAuthn) as a second factor, on the Yubico {@code webauthn-server-core}
 * library, which does the ceremony verification (challenge, origin, rp id hash, signature, attestation).
 *
 * <p><b>Enrolment.</b> {@link #beginEnrollment} returns the browser's creation options (shown to
 * {@code navigator.credentials.create}) and keeps the request, challenge included, on the pending factor.
 * {@link #confirmEnrollment} takes the browser's response JSON as the proof and, if it verifies, stores the
 * credential id, the COSE public key and the signature counter on the factor.
 *
 * <p><b>Login / step-up.</b> {@link #issueChallenge} returns the request options for
 * {@code navigator.credentials.get} and stores the request on <i>every</i> active key of the user, so
 * whichever key the browser picks can answer it. {@link #verify} takes the assertion JSON as the "code". A
 * key only ever judges an assertion made by itself (matching credential id); the request is bound to the
 * login or step-up that asked and to its expiry, and is single use: spent on the first assertion
 * attempted against it, success or not.
 *
 * <p><b>Passkey sign-in.</b> With {@code passkey-login.enabled}, new keys are registered as discoverable credentials
 * with user verification, so {@link WebAuthnPasskeyLoginProvider} can sign the person in with the key alone.
 *
 * <p><b>Replay.</b> The signature counter, when the authenticator keeps one, must rise; it is advanced
 * atomically. Authenticators that always report 0 are accepted as such, until one has ever reported more.
 */
public class WebAuthnMfaProvider implements MfaProvider {

    public static final String TYPE = "WEBAUTHN";

    static final String CREDENTIAL_ID = "credentialId";
    static final String PUBLIC_KEY = "publicKey";
    private static final String REGISTRATION_REQUEST = "registrationRequest";
    private static final String ASSERTION_REQUEST = "assertionRequest";
    private static final String ASSERTION_BINDING = "assertionBinding";
    private static final String ASSERTION_EXPIRES = "assertionExpires";

    private static final Logger log = LoggerFactory.getLogger(WebAuthnMfaProvider.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() { };

    private final FactorStore factors;
    private final RelyingParty rp;
    private final WebAuthnProperties props;
    private final Clock clock;

    public WebAuthnMfaProvider(FactorStore factors, WebAuthnProperties props, Clock clock) {
        this.factors = factors;
        this.props   = props;
        this.clock   = clock;
        this.rp      = RelyingParties.of(factors, props, clock);
    }

    @Override
    public String mfaType() { return TYPE; }

    // ── enrolment ───────────────────────────────────────────────────────────────

    @Override
    public Map<String, Object> beginEnrollment(BaseUser user, Factor factor, Map<String, String> request) {
        String account = user.getEmail() != null ? user.getEmail() : user.getId();
        String display = user.getName() != null && !user.getName().isBlank() ? user.getName() : account;
        StartRegistrationOptions.StartRegistrationOptionsBuilder start = StartRegistrationOptions.builder()
                .user(UserIdentity.builder().name(account).displayName(display)
                        .id(FactorCredentialRepository.handle(user.getId())).build());
        if (props.getPasskeyLogin().isEnabled()) {
            // A passkey that can sign in alone: stored on the authenticator (discoverable) and unlocked by the person.
            start.authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                    .residentKey(ResidentKeyRequirement.REQUIRED)
                    .userVerification(UserVerificationRequirement.REQUIRED).build());
        } else if (props.isRequireUserVerification()) {
            start.authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                    .userVerification(UserVerificationRequirement.REQUIRED).build());
        }
        PublicKeyCredentialCreationOptions options = rp.startRegistration(start.build());
        try {
            factor.data(REGISTRATION_REQUEST, options.toJson());
            if (factor.getLabel() == null) factor.setLabel("Security key");
            return JSON.readValue(options.toCredentialsCreateJson(), MAP);
        } catch (JsonProcessingException e) {
            throw new FactorException(Reason.INVALID_STATE, "Could not build the registration options");
        }
    }

    @Override
    public boolean confirmEnrollment(BaseUser user, Factor factor, String proof) {
        String stored = factor.data(REGISTRATION_REQUEST);
        if (stored == null || proof == null) return false;
        try {
            PublicKeyCredentialCreationOptions options = PublicKeyCredentialCreationOptions.fromJson(stored);
            PublicKeyCredential<AuthenticatorAttestationResponse, ClientRegistrationExtensionOutputs> response =
                    PublicKeyCredential.parseRegistrationResponseJson(proof);
            RegistrationResult result = rp.finishRegistration(FinishRegistrationOptions.builder()
                    .request(options).response(response).build());

            String credentialId = result.getKeyId().getId().getBase64Url();
            boolean alreadyHere = factors.findActiveByUserId(user.getId()).stream()
                    .anyMatch(f -> credentialId.equals(f.data(CREDENTIAL_ID)));
            if (alreadyHere) return false;

            factor.data(CREDENTIAL_ID, credentialId);
            factor.data(PUBLIC_KEY, result.getPublicKeyCose().getBase64Url());
            factor.setCounter(result.getSignatureCount());
            factor.getData().remove(REGISTRATION_REQUEST);
            return true;
        } catch (RegistrationFailedException | IOException | RuntimeException e) {
            log.debug("[tsk-auth] WebAuthn registration did not verify: {}", e.getClass().getSimpleName());
            return false;
        }
    }

    // ── login / step-up ─────────────────────────────────────────────────────────

    @Override
    public Map<String, Object> issueChallenge(BaseUser user, Factor factor, String stateId) {
        List<Factor> keys = activeKeys(user.getId());
        if (keys.isEmpty()) return Map.of();

        StartAssertionOptions.StartAssertionOptionsBuilder start = StartAssertionOptions.builder().username(user.getId());
        if (props.isRequireUserVerification()) start.userVerification(UserVerificationRequirement.REQUIRED);
        AssertionRequest request = rp.startAssertion(start.build());
        try {
            String json = request.toJson();
            String expires = clock.instant().plus(Duration.ofMinutes(props.getChallengeExpiryMinutes())).toString();
            for (Factor key : keys) {
                key.data(ASSERTION_REQUEST, json);
                key.data(ASSERTION_BINDING, binding(stateId));
                key.data(ASSERTION_EXPIRES, expires);
                factors.save(key);
            }
            return JSON.readValue(request.toCredentialsGetJson(), MAP);
        } catch (JsonProcessingException e) {
            throw new FactorException(Reason.INVALID_STATE, "Could not build the assertion request");
        }
    }

    @Override
    public boolean verify(BaseUser user, Factor factor, String code, String stateId) {
        String request = factor.data(ASSERTION_REQUEST);
        String credentialId = factor.data(CREDENTIAL_ID);
        Instant expires = parse(factor.data(ASSERTION_EXPIRES));
        if (request == null || credentialId == null || code == null || code.isBlank()
                || !binding(stateId).equals(factor.data(ASSERTION_BINDING))
                || expires == null || !expires.isAfter(clock.instant())) {
            return false;
        }
        PublicKeyCredential<AuthenticatorAssertionResponse, ClientAssertionExtensionOutputs> response;
        try {
            response = PublicKeyCredential.parseAssertionResponseJson(code);
        } catch (IOException | RuntimeException e) {
            return false;
        }
        // Another of the user's keys answered: that is its factor's business, not this one's.
        if (!credentialId.equals(response.getId().getBase64Url())) return false;

        // From here on the request is spent, whatever happens.
        spend(user.getId());
        try {
            AssertionResult result = rp.finishAssertion(FinishAssertionOptions.builder()
                    .request(AssertionRequest.fromJson(request)).response(response).build());
            if (!result.isSuccess() || !user.getId().equals(result.getUsername())) return false;

            long count = result.getSignatureCount();
            Instant now = clock.instant();
            if (count > 0 || (factor.getCounter() != null && factor.getCounter() > 0)) {
                return factors.advanceCounter(factor.getId(), count, now);   // must rise; atomic
            }
            factors.touchLastUsedAt(factor.getId(), now);                     // counter-less authenticator
            return true;
        } catch (AssertionFailedException | IOException | RuntimeException e) {
            log.debug("[tsk-auth] WebAuthn assertion did not verify: {}", e.getClass().getSimpleName());
            return false;
        }
    }

    // ── internals ───────────────────────────────────────────────────────────────

    private List<Factor> activeKeys(String userId) {
        return factors.findActiveByUserId(userId).stream()
                .filter(f -> TYPE.equalsIgnoreCase(f.getType()) && f.data(CREDENTIAL_ID) != null)
                .toList();
    }

    /** Removes the pending request from every key of the user. */
    private void spend(String userId) {
        for (Factor key : activeKeys(userId)) {
            if (key.data(ASSERTION_REQUEST) == null) continue;
            key.getData().remove(ASSERTION_REQUEST);
            key.getData().remove(ASSERTION_BINDING);
            key.getData().remove(ASSERTION_EXPIRES);
            factors.save(key);
        }
    }

    private static String binding(String stateId) {
        return stateId == null ? "stepup" : "login:" + stateId;
    }

    private static Instant parse(String s) {
        try {
            return s == null ? null : Instant.parse(s);
        } catch (RuntimeException e) {
            return null;
        }
    }
}
