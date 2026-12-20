package dev.tsk.auth.core.port;

/**
 * Port for encrypting and decrypting HttpOnly cookie values.
 *
 * Format: "{kid}.{base64url(iv + ciphertext)}"
 *   kid  — auto-derived from AES key fingerprint, used for key rotation
 *   iv   — 12-byte random nonce (GCM standard)
 *   ciphertext — AES-256-GCM encrypted plaintext
 *
 * The kid tells the decryptor which AES key to use instantly — no trial-and-error.
 */
public interface CookieEncryptor {

    /**
     * Encrypt plaintext and return cookie-safe string with kid prefix.
     * Uses the currently active COOKIE key.
     */
    String encrypt(String plaintext);

    /**
     * Decrypt a cookie value.
     * Reads kid from prefix → looks up the right AES key → decrypts.
     * Supports old kids during rotation window.
     */
    String decrypt(String cookieValue);
}
