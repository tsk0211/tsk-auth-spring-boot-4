package dev.tsk.auth.autoconfigure.crypto;

import dev.tsk.auth.core.model.SigningKey;
import dev.tsk.auth.core.port.CookieEncryptor;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * AES-256-GCM cookie encryption.
 *
 * Cookie format: "{kid}.{base64url(iv[12] + ciphertext + gcmTag[16])}"
 *
 * kid is auto-derived from key fingerprint — tells decryptor which AES key to use.
 * Supports multiple keys simultaneously during rotation window.
 */
public class AesGcmCookieEncryptor implements CookieEncryptor {

    private static final org.slf4j.Logger log =
            org.slf4j.LoggerFactory.getLogger(AesGcmCookieEncryptor.class);

    private static final String ALGORITHM    = "AES/GCM/NoPadding";
    private static final int    IV_BYTES     = 12;
    private static final int    GCM_TAG_BITS = 128;

    private final KeyGenerationService keyService;
    private final SecureRandom         random = new SecureRandom();

    public AesGcmCookieEncryptor(KeyGenerationService keyService) {
        this.keyService = keyService;
    }

    @Override
    public String encrypt(String plaintext) {
        String kid      = keyService.activeKidFor(SigningKey.Type.COOKIE);
        SecretKey aesKey = keyService.aesKeyFor(kid);

        try {
            byte[] iv = new byte[IV_BYTES];
            random.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            // BUG-4 fix: always use UTF-8, not the platform default charset
            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            // Combine iv + ciphertext
            byte[] combined = new byte[IV_BYTES + ciphertext.length];
            System.arraycopy(iv,         0, combined, 0,        IV_BYTES);
            System.arraycopy(ciphertext, 0, combined, IV_BYTES, ciphertext.length);

            // Format: kid.base64url(iv+cipher)
            return kid + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(combined);
        } catch (Exception e) {
            throw new IllegalStateException("Cookie encryption failed", e);
        }
    }

    @Override
    public String decrypt(String cookieValue) {
        if (cookieValue == null || !cookieValue.contains(".")) {
            throw new IllegalArgumentException("Invalid cookie format — expected kid.base64data");
        }

        int dotIdx   = cookieValue.indexOf('.');
        String kid   = cookieValue.substring(0, dotIdx);
        String b64   = cookieValue.substring(dotIdx + 1);

        SecretKey aesKey = keyService.aesKeyFor(kid);  // O(1) — direct kid lookup, no trial loop

        try {
            byte[] combined   = Base64.getUrlDecoder().decode(b64);
            byte[] iv         = new byte[IV_BYTES];
            byte[] ciphertext = new byte[combined.length - IV_BYTES];
            System.arraycopy(combined, 0,        iv,         0, IV_BYTES);
            System.arraycopy(combined, IV_BYTES, ciphertext, 0, ciphertext.length);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            // BUG-4 fix: symmetric with encrypt — explicit UTF-8
            return new String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8);
        } catch (Exception e) {
            // L-2 fix: don't include kid in the user-facing exception message.
            // It's not a secret, but it narrows attack-surface info unnecessarily.
            log.debug("[tsk-auth] Cookie decryption failed for kid={}", kid, e);
            throw new IllegalStateException("Invalid or tampered refresh cookie", e);
        }
    }
}
