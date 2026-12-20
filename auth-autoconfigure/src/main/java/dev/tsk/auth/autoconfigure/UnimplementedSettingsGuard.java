package dev.tsk.auth.autoconfigure;

import org.springframework.beans.factory.InitializingBean;
import org.springframework.core.env.Environment;

import java.util.Map;

/**
 * Fails startup when a setting for a parked, not-yet-implemented authentication method is switched on.
 *
 * Those settings were commented out of {@link AuthProperties} on purpose (kept as the roadmap, not
 * deleted). Without this guard, {@code tsk.auth.providers.passwordless.magic-link.enabled=true} would be
 * silently ignored and an operator would believe a login method exists that does not. Only a truthy value
 * fails: leaving the setting at {@code false} (or absent) is fine.
 *
 * To implement one of these: add the provider, restore its properties block, and remove its entry here.
 */
public class UnimplementedSettingsGuard implements InitializingBean {

    /** property -> what it would have enabled. Keep in step with the parked blocks in AuthProperties. */
    static final Map<String, String> PARKED = Map.of(
            "tsk.auth.providers.passwordless.magic-link.enabled", "magic-link login",
            "tsk.auth.providers.passwordless.email-otp.enabled", "email OTP login",
            "tsk.auth.providers.passwordless.sms-otp.enabled", "SMS OTP login",
            "tsk.auth.providers.saml.enabled", "SAML SSO",
            "tsk.auth.providers.webauthn.passkeys.enabled", "passkeys / WebAuthn",
            "tsk.auth.providers.webauthn.qr-transfer.enabled", "QR cross-device login");

    private final Environment env;

    public UnimplementedSettingsGuard(Environment env) {
        this.env = env;
    }

    @Override
    public void afterPropertiesSet() {
        PARKED.forEach((property, feature) -> {
            if (Boolean.TRUE.equals(env.getProperty(property, Boolean.class, false))) {
                throw new IllegalStateException("[tsk-auth] " + property + "=true, but " + feature
                        + " is not implemented yet (parked on the roadmap). Remove the setting or set it to false.");
            }
        });
    }
}
