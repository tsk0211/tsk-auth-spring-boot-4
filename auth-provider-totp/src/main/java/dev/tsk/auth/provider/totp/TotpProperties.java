package dev.tsk.auth.provider.totp;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Typed config for the TOTP provider.
 *
 * Binds the same property path as AuthProperties.Mfa.Totp so both work:
 *   tsk.auth.providers.mfa.totp.issuer: "My App"
 *
 * Using a typed class avoids @Value string literals that silently diverge
 * from the canonical AuthProperties when a property is renamed.
 */
@ConfigurationProperties(prefix = "tsk.auth.providers.mfa.totp")
public class TotpProperties {

    private boolean enabled = true;
    /** Shown in the authenticator app (Google Authenticator, Authy, etc.). */
    private String issuer = "TSK Auth";

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    public String getIssuer() { return issuer; }
    public void setIssuer(String issuer) { this.issuer = issuer; }
}
