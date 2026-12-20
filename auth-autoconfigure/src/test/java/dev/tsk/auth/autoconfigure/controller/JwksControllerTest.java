package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.crypto.KeyGenerationService;
import dev.tsk.auth.core.model.SigningKey;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** The JWKS lists every RSA verification key, encoded the way other JWT libraries expect. */
class JwksControllerTest {

    @Test
    @SuppressWarnings("unchecked")
    void accessAndRefreshKeysAreListedWithoutTheSignByte() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        RSAPublicKey access = (RSAPublicKey) rsa.generateKeyPair().getPublic();
        RSAPublicKey refresh = (RSAPublicKey) rsa.generateKeyPair().getPublic();
        PublicKey ec = KeyPairGenerator.getInstance("EC").generateKeyPair().getPublic();
        KeyGenerationService keys = mock(KeyGenerationService.class);
        when(keys.allPublicKeysFor(SigningKey.Type.ACCESS)).thenReturn(Map.of("a1", access, "ec", ec));
        when(keys.allPublicKeysFor(SigningKey.Type.REFRESH)).thenReturn(Map.of("r1", refresh));

        List<Map<String, Object>> jwks = (List<Map<String, Object>>) new TskJwksController(keys).jwks().get("keys");

        assertThat(jwks).extracting(k -> k.get("kid")).containsExactlyInAnyOrder("a1", "r1");
        Map<String, Object> a1 = jwks.stream().filter(k -> "a1".equals(k.get("kid"))).findFirst().orElseThrow();
        assertThat(a1).containsEntry("kty", "RSA").containsEntry("alg", "RS256").containsEntry("use", "sig").containsEntry("e", "AQAB");
        byte[] n = Base64.getUrlDecoder().decode((String) a1.get("n"));
        assertThat(n[0]).as("no leading zero byte").isNotZero();
        assertThat(new BigInteger(1, n)).isEqualTo(access.getModulus());
    }
}
