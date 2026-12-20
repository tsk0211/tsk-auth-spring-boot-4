package dev.tsk.auth.autoconfigure.crypto;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * AES-256-GCM encrypt/decrypt for key material stored in the database.
 *
 * Used to wrap private keys and AES cookie keys before writing to DB.
 * The master secret (TSK_MASTER_SECRET) is the only value that needs
 * to be in shared config — all other keys are auto-generated and stored encrypted.
 *
 * Format of encrypted output: Base64(iv[12] + ciphertext + gcmTag[16])
 */
public class MasterSecretEncryptor {

    private static final String ALGORITHM    = "AES/GCM/NoPadding";
    private static final int    IV_BYTES     = 12;
    private static final int    GCM_TAG_BITS = 128;

    private final SecretKey masterKey;
    private final SecureRandom random = new SecureRandom();

    public MasterSecretEncryptor(byte[] masterSecretBytes) {
        if (masterSecretBytes.length != 32) {
            throw new IllegalArgumentException(
                "[tsk-auth] Master secret must be exactly 32 bytes (256 bits). " +
                "Generate with: openssl rand -base64 32");
        }
        this.masterKey = new SecretKeySpec(masterSecretBytes, "AES");
    }

    /** Marks a blob that is bound to a context (see {@link #encrypt(byte[], String)}); the base64 of the older format has no dot. */
    static final String CONTEXT_PREFIX = "v2.";

    /**
     * Encrypt plaintext key material, with no context. Kept for values that are not tied to one row.
     * @return Base64(iv + ciphertext+tag)
     */
    public String encrypt(byte[] plaintext) {
        return seal(plaintext, null);
    }

    /**
     * Encrypt key material <b>bound to a context</b> (for a signing key: its id and type). The context is authenticated, not
     * stored: the blob only decrypts when asked for with the same context, so a database writer cannot move a wrapped key
     * from one row to another and have it accepted there.
     * @return {@code v2.} + Base64(iv + ciphertext+tag)
     */
    public String encrypt(byte[] plaintext, String context) {
        return CONTEXT_PREFIX + seal(plaintext, context);
    }

    /** Decrypt a blob with no context. */
    public byte[] decrypt(String encrypted) {
        return open(encrypted, null);
    }

    /**
     * Decrypt a blob for {@code context}. A blob written before contexts existed (no {@code v2.} prefix) is still accepted,
     * with no context; see {@link #isContextBound}, which tells the caller to re-wrap it.
     */
    public byte[] decrypt(String encrypted, String context) {
        if (encrypted != null && encrypted.startsWith(CONTEXT_PREFIX)) {
            return open(encrypted.substring(CONTEXT_PREFIX.length()), context);
        }
        return open(encrypted, null);
    }

    /** False for a blob in the older format, which the caller should re-wrap with {@link #encrypt(byte[], String)}. */
    public boolean isContextBound(String encrypted) {
        return encrypted != null && encrypted.startsWith(CONTEXT_PREFIX);
    }

    private String seal(byte[] plaintext, String context) {
        try {
            byte[] iv = new byte[IV_BYTES];
            random.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, masterKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            if (context != null) cipher.updateAAD(context.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            byte[] ciphertext = cipher.doFinal(plaintext);

            // Prepend IV to ciphertext
            byte[] combined = new byte[IV_BYTES + ciphertext.length];
            System.arraycopy(iv,         0, combined, 0,        IV_BYTES);
            System.arraycopy(ciphertext, 0, combined, IV_BYTES, ciphertext.length);

            return Base64.getEncoder().encodeToString(combined);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to encrypt key material", e);
        }
    }

    private byte[] open(String encrypted, String context) {
        try {
            byte[] combined = Base64.getDecoder().decode(encrypted);

            byte[] iv         = new byte[IV_BYTES];
            byte[] ciphertext = new byte[combined.length - IV_BYTES];
            System.arraycopy(combined, 0,        iv,         0, IV_BYTES);
            System.arraycopy(combined, IV_BYTES, ciphertext, 0, ciphertext.length);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, masterKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            if (context != null) cipher.updateAAD(context.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return cipher.doFinal(ciphertext);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to decrypt key material — wrong master secret, or the blob does not belong to this key?", e);
        }
    }
}
