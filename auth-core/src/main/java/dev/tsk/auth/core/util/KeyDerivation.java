package dev.tsk.auth.core.util;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Keys for one purpose, derived from the base64 master secret, so a key never equals the secret itself and a
 * key made for one purpose is useless for another.
 */
public final class KeyDerivation {

    private KeyDerivation() {}

    /** The key for {@code purpose}, or null when no master secret is configured. */
    public static byte[] derive(String masterSecretBase64, String purpose) {
        if (masterSecretBase64 == null || masterSecretBase64.isBlank()) return null;
        byte[] master = Base64.getDecoder().decode(masterSecretBase64.trim());
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(master, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(purpose.getBytes(StandardCharsets.UTF_8)))
                    .getBytes(StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }
}
