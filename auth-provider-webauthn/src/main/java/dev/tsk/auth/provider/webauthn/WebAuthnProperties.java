package dev.tsk.auth.provider.webauthn;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * {@code tsk.auth.providers.mfa.webauthn.*}. Off by default; turning it on needs the relying-party id and the
 * origins your frontend runs on, because a security key is bound to them and will not work anywhere else.
 *
 * <pre>
 * tsk.auth.providers.mfa.webauthn:
 *   enabled: true
 *   rp-id: example.com                      # the domain (no scheme or port) the keys are registered for
 *   rp-name: Example                        # shown by the browser when a key is created
 *   origins: [ "https://app.example.com" ]  # exact origins of the frontend (https; http://localhost for development)
 *   require-user-verification: false        # true: PIN or biometric on every use (the key proves "who", not just "has")
 *   challenge-expiry-minutes: 5
 *   passkey-login:
 *     enabled: false                        # true: sign in with a passkey alone (no username or password)
 * </pre>
 */
@ConfigurationProperties(prefix = "tsk.auth.providers.mfa.webauthn")
public class WebAuthnProperties {

    private boolean enabled = false;
    private String rpId;
    private String rpName = "TSK Auth";
    private Set<String> origins = new LinkedHashSet<>();
    private boolean requireUserVerification = false;
    private long challengeExpiryMinutes = 5;
    private final PasskeyLogin passkeyLogin = new PasskeyLogin();

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    public String getRpId() { return rpId; }
    public void setRpId(String rpId) { this.rpId = rpId; }

    public String getRpName() { return rpName; }
    public void setRpName(String rpName) { this.rpName = rpName; }

    public Set<String> getOrigins() { return origins; }
    public void setOrigins(Set<String> origins) { this.origins = origins != null ? origins : new LinkedHashSet<>(); }

    public boolean isRequireUserVerification() { return requireUserVerification; }
    public void setRequireUserVerification(boolean requireUserVerification) { this.requireUserVerification = requireUserVerification; }

    public long getChallengeExpiryMinutes() { return challengeExpiryMinutes; }
    public void setChallengeExpiryMinutes(long challengeExpiryMinutes) { this.challengeExpiryMinutes = Math.max(1, challengeExpiryMinutes); }

    public PasskeyLogin getPasskeyLogin() { return passkeyLogin; }

    /**
     * {@code passkey-login.*}: sign in with a passkey alone. Keys registered while this is on are discoverable and
     * need the person's fingerprint, face or PIN, so one key answers for both factors. Keys registered before it was
     * turned on stay second factors until the person adds a new one.
     */
    public static class PasskeyLogin {
        private boolean enabled = false;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
    }
}
