package dev.tsk.auth.provider.webauthn;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.data.AuthenticatorAssertionResponse;
import com.yubico.webauthn.data.ClientAssertionExtensionOutputs;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.UserVerificationRequirement;
import com.yubico.webauthn.exception.AssertionFailedException;
import dev.tsk.auth.core.mfa.FactorException;
import dev.tsk.auth.core.mfa.FactorException.Reason;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.provider.PasskeyLoginProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;

/**
 * Passkey sign-in on the Yubico library: a usernameless assertion with user verification required.
 *
 * <p>{@link #start} asks for an assertion with no allowed-credentials list, so the browser offers the person's
 * discoverable passkeys for this site. {@link #finish} parses the answer, and the library looks the credential up by
 * its id and the user handle the authenticator returned (the user handle is the account id, see
 * {@link FactorCredentialRepository}). It then checks the challenge, origin, relying-party id, user verification and
 * signature. Only an ACTIVE WebAuthn factor of that account can answer, and its signature counter is advanced
 * atomically, so of two requests replaying one assertion at most one succeeds.
 */
public class WebAuthnPasskeyLoginProvider implements PasskeyLoginProvider {

    private static final Logger log = LoggerFactory.getLogger(WebAuthnPasskeyLoginProvider.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() { };

    private final FactorStore factors;
    private final RelyingParty rp;
    private final WebAuthnProperties props;
    private final Clock clock;

    public WebAuthnPasskeyLoginProvider(FactorStore factors, WebAuthnProperties props, Clock clock) {
        this.factors = factors;
        this.props   = props;
        this.clock   = clock;
        this.rp      = RelyingParties.of(factors, props, clock);
    }

    @Override
    public Challenge start() {
        AssertionRequest request = rp.startAssertion(StartAssertionOptions.builder()
                .userVerification(UserVerificationRequirement.REQUIRED)
                .timeout(Duration.ofMinutes(props.getChallengeExpiryMinutes()).toMillis())
                .build());
        try {
            return new Challenge(JSON.readValue(request.toCredentialsGetJson(), MAP), request.toJson());
        } catch (JsonProcessingException e) {
            throw new FactorException(Reason.INVALID_STATE, "Could not build the passkey request");
        }
    }

    @Override
    public Optional<String> finish(String request, String assertion) {
        if (request == null || assertion == null || assertion.isBlank()) return Optional.empty();
        try {
            PublicKeyCredential<AuthenticatorAssertionResponse, ClientAssertionExtensionOutputs> response =
                    PublicKeyCredential.parseAssertionResponseJson(assertion);
            // Without a user handle the credential is not discoverable and names no account.
            if (response.getResponse().getUserHandle().isEmpty()) return Optional.empty();

            AssertionResult result = rp.finishAssertion(FinishAssertionOptions.builder()
                    .request(AssertionRequest.fromJson(request)).response(response).build());
            if (!result.isSuccess() || !result.isUserVerified()) return Optional.empty();

            String userId = result.getUsername();
            String credentialId = response.getId().getBase64Url();
            Optional<Factor> key = factors.findActiveByUserId(userId).stream()
                    .filter(f -> WebAuthnMfaProvider.TYPE.equalsIgnoreCase(f.getType()))
                    .filter(f -> credentialId.equals(f.data(WebAuthnMfaProvider.CREDENTIAL_ID)))
                    .findFirst();
            if (key.isEmpty()) return Optional.empty();

            Factor factor = key.get();
            long count = result.getSignatureCount();
            if (count > 0 || (factor.getCounter() != null && factor.getCounter() > 0)) {
                if (!factors.advanceCounter(factor.getId(), count, clock.instant())) return Optional.empty();
            } else {
                factors.touchLastUsedAt(factor.getId(), clock.instant());   // counter-less authenticator
            }
            return Optional.of(userId);
        } catch (AssertionFailedException | IOException | RuntimeException e) {
            log.debug("[tsk-auth] Passkey sign-in did not verify: {}", e.getClass().getSimpleName());
            return Optional.empty();
        }
    }
}
