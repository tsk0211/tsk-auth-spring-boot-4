package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.crypto.KeyGenerationService;
import dev.tsk.auth.core.model.SigningKey;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Publishes the JSON Web Key Set at /.well-known/jwks.json.
 *
 * Any service (gateway, microservice) can fetch this once, cache it,
 * and validate tokens independently without calling the auth service.
 *
 * Contains ALL active and retiring RSA public keys for ACCESS and REFRESH types.
 * COOKIE (AES) keys are never published — symmetric, must stay private.
 */
@RestController
public class TskJwksController implements JwksApi {

    private final KeyGenerationService keyService;

    public TskJwksController(KeyGenerationService keyService) {
        this.keyService = keyService;
    }

    @Override
    public Map<String, Object> jwks() {
        List<Map<String, Object>> keys = new ArrayList<>();

        // Include ACCESS and REFRESH public keys (ACTIVE + RETIRING — needed for rotation window)
        addKeysForType(keys, SigningKey.Type.ACCESS);
        addKeysForType(keys, SigningKey.Type.REFRESH);

        return Map.of("keys", keys);
    }

    /** Strip the leading 0x00 sign byte BigInteger adds for positive two's-complement numbers. */
    private static byte[] stripLeadingZero(byte[] bytes) {
        if (bytes.length > 1 && bytes[0] == 0x00) {
            return Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        return bytes;
    }

    private void addKeysForType(List<Map<String, Object>> keys, String keyType) {
        Map<String, PublicKey> publicKeys = keyService.allPublicKeysFor(keyType);
        publicKeys.forEach((kid, publicKey) -> {
            if (publicKey instanceof RSAPublicKey rsaKey) {
                // BUG-6 fix: BigInteger.toByteArray() prepends a 0x00 sign byte when the MSB is set
                // (two's-complement positive representation). JWT RFC 7518 §6.3 requires unsigned
                // big-endian encoding with no leading zeros. Node, Go, and Rust JWT libraries
                // reject the extra byte and fail signature validation.
                byte[] n = stripLeadingZero(rsaKey.getModulus().toByteArray());
                byte[] e = stripLeadingZero(rsaKey.getPublicExponent().toByteArray());
                keys.add(Map.of(
                        "kty", "RSA",
                        "use", "sig",
                        "alg", "RS256",
                        "kid", kid,
                        "n",   Base64.getUrlEncoder().withoutPadding().encodeToString(n),
                        "e",   Base64.getUrlEncoder().withoutPadding().encodeToString(e)
                ));
            }
        });
    }
}
