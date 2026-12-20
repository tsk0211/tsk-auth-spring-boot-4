package dev.tsk.auth.autoconfigure.properties;

/**
 * Settings bound through {@link dev.tsk.auth.autoconfigure.AuthProperties.Mfa}; use that type in application code.
 */
public class MfaSettings {
    private Totp totp = new Totp();

    public Totp getTotp() { return totp; }
    public void setTotp(Totp totp) { this.totp = totp; }

    public static class Totp {
        private boolean enabled = true;
        /** Shown in the authenticator app (e.g. Google Authenticator). */
        private String issuer = "TSK Auth";

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }

        public String getIssuer() { return issuer; }
        public void setIssuer(String issuer) { this.issuer = issuer; }
    }
}
