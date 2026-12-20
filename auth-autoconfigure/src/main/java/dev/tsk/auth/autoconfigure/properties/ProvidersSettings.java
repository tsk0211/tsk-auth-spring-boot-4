package dev.tsk.auth.autoconfigure.properties;

import dev.tsk.auth.autoconfigure.AuthProperties.Credential;
import dev.tsk.auth.autoconfigure.AuthProperties.M2m;
import dev.tsk.auth.autoconfigure.AuthProperties.Mfa;
import dev.tsk.auth.autoconfigure.AuthProperties.OAuth2;

/**
 * Settings bound through {@link dev.tsk.auth.autoconfigure.AuthProperties.Providers}; use that type in application code.
 */
public class ProvidersSettings {
    private Credential credential = new Credential();
    private Mfa mfa = new Mfa();
    // PARKED (not implemented yet) — private Passwordless passwordless = new Passwordless();
    private OAuth2 oauth2 = new OAuth2();
    // PARKED (not implemented yet) — private Saml saml = new Saml();
    // PARKED (not implemented yet) — private WebAuthn webauthn = new WebAuthn();
    private M2m m2m = new M2m();

    public Credential getCredential() { return credential; }
    public void setCredential(Credential credential) { this.credential = credential; }

    public Mfa getMfa() { return mfa; }
    public void setMfa(Mfa mfa) { this.mfa = mfa; }

    // PARKED (not implemented yet) — public Passwordless getPasswordless() { return passwordless; }
    // PARKED (not implemented yet) — public void setPasswordless(Passwordless passwordless) { this.passwordless = passwordless; }

    public OAuth2 getOauth2() { return oauth2; }
    public void setOauth2(OAuth2 oauth2) { this.oauth2 = oauth2; }

    // PARKED (not implemented yet) — public Saml getSaml() { return saml; }
    // PARKED (not implemented yet) — public void setSaml(Saml saml) { this.saml = saml; }

    // PARKED (not implemented yet) — public WebAuthn getWebauthn() { return webauthn; }
    // PARKED (not implemented yet) — public void setWebauthn(WebAuthn webauthn) { this.webauthn = webauthn; }

    public M2m getM2m() { return m2m; }
    public void setM2m(M2m m2m) { this.m2m = m2m; }

// ══════════════════════════════════════════════════════════════════════
// PARKED — NOT IMPLEMENTED YET (kept on purpose; do not delete). Passwordless login settings (magic link, email OTP, SMS OTP).
// To bring it back: uncomment this block, the matching field + getter/setter, and the entries in
// docs/guide/03-configuration.md, and add the provider that reads it.
// Planned order (owner's decision): finish email (tsk-email) -> SMS + phone verification -> passwordless.
// (Claude: if asked about the authentication roadmap, this is the place to start.)
// ══════════════════════════════════════════════════════════════════════
//     public static class Passwordless {
//         private MagicLink magicLink = new MagicLink();
//         private EmailOtp emailOtp = new EmailOtp();
//         private SmsOtp smsOtp = new SmsOtp();

//         public MagicLink getMagicLink() { return magicLink; }
//         public void setMagicLink(MagicLink v) { this.magicLink = v; }

//         public EmailOtp getEmailOtp() { return emailOtp; }
//         public void setEmailOtp(EmailOtp v) { this.emailOtp = v; }

//         public SmsOtp getSmsOtp() { return smsOtp; }
//         public void setSmsOtp(SmsOtp v) { this.smsOtp = v; }

//         public static class MagicLink {
//             private boolean enabled = false;
//             private boolean requireEmailVerification = true;
//             private int expiryMinutes = 15;

//             public boolean isEnabled() { return enabled; }
//             public void setEnabled(boolean enabled) { this.enabled = enabled; }

//             public boolean isRequireEmailVerification() { return requireEmailVerification; }
//             public void setRequireEmailVerification(boolean v) { this.requireEmailVerification = v; }

//             public int getExpiryMinutes() { return expiryMinutes; }
//             public void setExpiryMinutes(int v) { this.expiryMinutes = v; }
//         }

//         public static class EmailOtp {
//             private boolean enabled = false;
//             private int expiryMinutes = 10;
//             private int codeLength = 6;

//             public boolean isEnabled() { return enabled; }
//             public void setEnabled(boolean enabled) { this.enabled = enabled; }

//             public int getExpiryMinutes() { return expiryMinutes; }
//             public void setExpiryMinutes(int v) { this.expiryMinutes = v; }

//             public int getCodeLength() { return codeLength; }
//             public void setCodeLength(int v) { this.codeLength = v; }
//         }

//         public static class SmsOtp {
//             private boolean enabled = false;
//             private int expiryMinutes = 10;
//             private int codeLength = 6;
//             /** twilio | aws-sns | vonage | messagebird */
//             private String smsProvider = "twilio";

//             public boolean isEnabled() { return enabled; }
//             public void setEnabled(boolean enabled) { this.enabled = enabled; }

//             public int getExpiryMinutes() { return expiryMinutes; }
//             public void setExpiryMinutes(int v) { this.expiryMinutes = v; }

//             public int getCodeLength() { return codeLength; }
//             public void setCodeLength(int v) { this.codeLength = v; }

//             public String getSmsProvider() { return smsProvider; }
//             public void setSmsProvider(String v) { this.smsProvider = v; }
//         }
//     }
}
