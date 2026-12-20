package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.controller.TskJwksController;
import dev.tsk.auth.autoconfigure.controller.JwksApi;
import dev.tsk.auth.autoconfigure.crypto.AesGcmCookieEncryptor;
import dev.tsk.auth.autoconfigure.crypto.KeyGenerationService;
import dev.tsk.auth.autoconfigure.crypto.MasterSecretEncryptor;
import dev.tsk.auth.autoconfigure.crypto.MasterSecretTotpEncryptor;
import dev.tsk.auth.core.port.*;
import dev.tsk.auth.token.JwtTokenService;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import java.util.Base64;
import org.springframework.context.annotation.Configuration;

/** Part of {@link AuthAutoConfiguration}: Master secret, signing and encryption keys, the token service, cookie encryption, the JWKS endpoint and TOTP secret encryption. */
@Configuration(proxyBeanMethods = false)
class AuthKeysConfiguration {

    // ── Master secret + key management ───────────────────────────────────────────

    @Bean
    @ConditionalOnMissingBean(MasterSecretEncryptor.class)
    public MasterSecretEncryptor masterSecretEncryptor(AuthProperties props) {
        String masterSecret = props.getJwt().getMasterSecret();
        if (masterSecret == null || masterSecret.isBlank()) {
            throw new IllegalStateException(
                "[tsk-auth] tsk.auth.jwt.master-secret is required. " +
                "Generate a 256-bit base64 key: openssl rand -base64 32");
        }
        // L-1 fix: catch invalid-Base64 with a clear message instead of a raw IllegalArgumentException.
        // trim() strips CRLF/whitespace that env-var readers on Windows may append to the value.
        byte[] keyBytes;
        try {
            keyBytes = Base64.getDecoder().decode(masterSecret.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(
                "[tsk-auth] tsk.auth.jwt.master-secret is not valid Base64. " +
                "Generate with: openssl rand -base64 32", e);
        }
        if (isTrivialKey(keyBytes)) {
            throw new IllegalStateException(
                "[tsk-auth] tsk.auth.jwt.master-secret is a known-weak/trivial key " +
                "(every byte is the same value, e.g. all zeros). This key encrypts every " +
                "signing key and TOTP secret at rest — a non-random value defeats that " +
                "protection entirely. Generate a real key: openssl rand -base64 32");
        }
        return new MasterSecretEncryptor(keyBytes);
    }

    // Rejects keys with zero entropy (every byte identical, e.g. all-zero or all-0xFF).
    // Doesn't attempt general weak-key/entropy detection — just blocks the trivial,
    // easy-to-accidentally-ship case of a constant byte value.
    private static boolean isTrivialKey(byte[] keyBytes) {
        if (keyBytes.length == 0) {
            return true;
        }
        byte first = keyBytes[0];
        for (byte b : keyBytes) {
            if (b != first) {
                return false;
            }
        }
        return true;
    }

    @Bean
    @ConditionalOnMissingBean(KeyGenerationService.class)
    public KeyGenerationService keyGenerationService(SigningKeyStore signingKeyStore,
                                                     MasterSecretEncryptor encryptor) {
        KeyGenerationService service = new KeyGenerationService(signingKeyStore, encryptor);
        service.initialize();   // auto-generate ACCESS, REFRESH, COOKIE keys if not in DB
        return service;
    }

    // ── Token service (RSA-256, kids from DB) ────────────────────────────────────

    @Bean
    @ConditionalOnMissingBean(TokenService.class)
    public TokenService tokenService(AuthProperties props, KeyGenerationService keyService) {
        AuthProperties.Jwt jwt = props.getJwt();
        return new JwtTokenService(keyService, jwt.getAccessExpiryMs(), jwt.getRefreshExpiryMs());
    }

    // ── Cookie encryption (AES-256-GCM, kid auto-derived) ────────────────────────

    @Bean
    @ConditionalOnMissingBean(CookieEncryptor.class)
    public CookieEncryptor cookieEncryptor(KeyGenerationService keyService) {
        return new AesGcmCookieEncryptor(keyService);
    }

    // ── JWKS endpoint ─────────────────────────────────────────────────────────────

    @Bean
    @ConditionalOnMissingBean(JwksApi.class)
    public TskJwksController jwksController(KeyGenerationService keyService) {
        return new TskJwksController(keyService);
    }

    // ── TOTP secret encryption (H-2) ─────────────────────────────────────────────

    @Bean
    @ConditionalOnMissingBean(TotpSecretEncryptor.class)
    public TotpSecretEncryptor totpSecretEncryptor(MasterSecretEncryptor encryptor) {
        return new MasterSecretTotpEncryptor(encryptor);
    }
}
