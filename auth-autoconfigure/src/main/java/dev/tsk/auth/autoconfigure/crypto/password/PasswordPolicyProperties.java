package dev.tsk.auth.autoconfigure.crypto.password;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** {@code tsk.auth.password-policy.*}: rules every new password must meet (sign-up, change, reset). */
@ConfigurationProperties(prefix = "tsk.auth.password-policy")
public class PasswordPolicyProperties {

    /** Minimum length in characters. */
    private int minLength = 8;

    /** Maximum length in UTF-8 bytes. 72 is BCrypt's limit; raise it only with Argon2. */
    private int maxBytes = 72;

    /** How many of lower case, upper case, digits and symbols must appear. 0 switches it off. */
    private int minCharacterClasses = 2;

    /** Refuse passwords on the bundled common-password list (and the extra list, if set). No network calls. */
    private boolean rejectCommon = true;

    /** Extra list to refuse, one password per line, as a Spring resource location ({@code classpath:} or {@code file:}). */
    private String commonPasswordsLocation;

    /** Refuse a password that contains the email's local part or the username (4 characters or more). */
    private boolean rejectIdentity = true;

    public int getMinLength() { return minLength; }
    public void setMinLength(int v) { this.minLength = v; }
    public int getMaxBytes() { return maxBytes; }
    public void setMaxBytes(int v) { this.maxBytes = v; }
    public int getMinCharacterClasses() { return minCharacterClasses; }
    public void setMinCharacterClasses(int v) { this.minCharacterClasses = v; }
    public boolean isRejectCommon() { return rejectCommon; }
    public void setRejectCommon(boolean v) { this.rejectCommon = v; }
    public String getCommonPasswordsLocation() { return commonPasswordsLocation; }
    public void setCommonPasswordsLocation(String v) { this.commonPasswordsLocation = v; }
    public boolean isRejectIdentity() { return rejectIdentity; }
    public void setRejectIdentity(boolean v) { this.rejectIdentity = v; }

    TskPasswordPolicy.Rules toRules() {
        return new TskPasswordPolicy.Rules(minLength, maxBytes, minCharacterClasses, rejectCommon, rejectIdentity);
    }
}
