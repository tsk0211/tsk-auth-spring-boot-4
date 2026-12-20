package dev.tsk.email.outbox;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Encrypts stored payloads with AES-256-GCM. The entry id is authenticated with each payload, so a payload copied to
 * another entry does not decrypt.
 *
 * <p>Stored form: {@code tsk1:<key id>:<base64(iv | ciphertext | tag)>}. The key id is derived from the key, so keys can
 * be rotated: new payloads use the current key, and payloads sealed with a previous key still open until they are sent.
 * Payloads stored without encryption are refused, so nobody with write access to the store can slip in a message.
 */
public final class AesGcmPayloadSeal implements PayloadSeal {

    private static final String PREFIX = "tsk1:";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final String currentId;
    private final Map<String, SecretKeySpec> keys = new LinkedHashMap<>();
    private final SecureRandom random = new SecureRandom();

    /**
     * @param current  32 bytes, base64 encoded ({@code openssl rand -base64 32}); every instance needs the same value
     * @param previous earlier keys, still accepted for reading
     */
    public AesGcmPayloadSeal(String current, List<String> previous) {
        SecretKeySpec key = key(current, "key");
        currentId = idOf(key);
        keys.put(currentId, key);
        for (String p : previous == null ? List.<String>of() : previous) {
            if (p == null || p.isBlank()) continue;
            SecretKeySpec old = key(p, "previous-keys");
            keys.putIfAbsent(idOf(old), old);
        }
    }

    @Override
    public String seal(String entryId, String payload) {
        try {
            byte[] iv = new byte[IV_BYTES];
            random.nextBytes(iv);
            byte[] sealed = cipher(Cipher.ENCRYPT_MODE, keys.get(currentId), iv, entryId)
                    .doFinal(payload.getBytes(StandardCharsets.UTF_8));
            byte[] out = Arrays.copyOf(iv, IV_BYTES + sealed.length);
            System.arraycopy(sealed, 0, out, IV_BYTES, sealed.length);
            return PREFIX + currentId + ":" + Base64.getEncoder().encodeToString(out);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("could not encrypt an outbox payload: " + e.getClass().getSimpleName());
        }
    }

    @Override
    public String open(String entryId, String stored) {
        if (stored == null || !stored.startsWith(PREFIX)) throw new IllegalArgumentException("outbox payload is not encrypted");
        int sep = stored.indexOf(':', PREFIX.length());
        if (sep < 0) throw new IllegalArgumentException("outbox payload is malformed");
        SecretKeySpec key = keys.get(stored.substring(PREFIX.length(), sep));
        if (key == null) throw new IllegalArgumentException("outbox payload was encrypted with an unknown key");
        try {
            byte[] in = Base64.getDecoder().decode(stored.substring(sep + 1));
            if (in.length <= IV_BYTES) throw new IllegalArgumentException("outbox payload is malformed");
            byte[] plain = cipher(Cipher.DECRYPT_MODE, key, Arrays.copyOf(in, IV_BYTES), entryId)
                    .doFinal(in, IV_BYTES, in.length - IV_BYTES);
            return new String(plain, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalArgumentException("outbox payload could not be decrypted: " + e.getClass().getSimpleName());
        }
    }

    private static Cipher cipher(int mode, SecretKeySpec key, byte[] iv, String entryId) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, key, new GCMParameterSpec(TAG_BITS, iv));
        c.updateAAD(entryId.getBytes(StandardCharsets.UTF_8));
        return c;
    }

    private static SecretKeySpec key(String base64, String setting) {
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(base64 == null ? "" : base64.trim());
        } catch (IllegalArgumentException e) {
            bytes = new byte[0];
        }
        if (bytes.length != 32) {
            throw new IllegalStateException("tsk.email.outbox.encryption." + setting
                    + " must be 32 random bytes, base64 encoded (openssl rand -base64 32)");
        }
        return new SecretKeySpec(bytes, "AES");
    }

    private static String idOf(SecretKeySpec key) {
        try {
            byte[] h = MessageDigest.getInstance("SHA-256").digest(key.getEncoded());
            return HexFormat.of().formatHex(h, 0, 4);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
