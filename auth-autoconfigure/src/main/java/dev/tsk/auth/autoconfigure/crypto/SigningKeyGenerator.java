package dev.tsk.auth.autoconfigure.crypto;

import dev.tsk.auth.core.model.SigningKey;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;

/**
 * Makes new signing keys for {@link KeyGenerationService}: the key itself, its id derived from its bytes, and the row to
 * store with the key wrapped under the master secret. Also reads and writes the public-key PEM kept in that row.
 */
final class SigningKeyGenerator {

    private static final int RSA_KEY_SIZE = 2048;

    /** A key just made: the row to store, plus the plain key material to cache. */
    record Generated(SigningKey row, PrivateKey privateKey, PublicKey publicKey, SecretKey aesKey) {}

    private final MasterSecretEncryptor encryptor;

    SigningKeyGenerator(MasterSecretEncryptor encryptor) {
        this.encryptor = encryptor;
    }

    Generated rsa(String keyType, String algorithm) {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(RSA_KEY_SIZE);
            KeyPair pair = gen.generateKeyPair();
            String kid = sha256Hex(pair.getPublic().getEncoded()).substring(0, 16).toUpperCase(Locale.ROOT);
            SigningKey sk = row(kid, keyType, algorithm,
                    encryptor.encrypt(pair.getPrivate().getEncoded(), KeyGenerationService.wrapContext(kid, keyType)),
                    encodePublicKeyPem(pair.getPublic()));
            return new Generated(sk, pair.getPrivate(), pair.getPublic(), null);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("RSA not available", e);
        }
    }

    Generated aes(String keyType) {
        try {
            KeyGenerator gen = KeyGenerator.getInstance("AES");
            gen.init(256);
            SecretKey aesKey = gen.generateKey();
            String kid = sha256Hex(aesKey.getEncoded()).substring(0, 8).toUpperCase(Locale.ROOT);
            SigningKey sk = row(kid, keyType, SigningKey.Algorithm.AES256,
                    encryptor.encrypt(aesKey.getEncoded(), KeyGenerationService.wrapContext(kid, keyType)), null);
            return new Generated(sk, null, null, aesKey);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("AES not available", e);
        }
    }

    private static SigningKey row(String kid, String keyType, String algorithm, String wrapped, String publicKeyPem) {
        SigningKey sk = new SigningKey();
        sk.setKid(kid);
        sk.setKeyType(keyType);
        sk.setStatus(SigningKey.Status.ACTIVE);
        sk.setAlgorithm(algorithm);
        sk.setEncryptedKeyMaterial(wrapped);
        sk.setPublicKeyPem(publicKeyPem);
        sk.setCreatedAt(Instant.now());
        return sk;
    }

    private static String sha256Hex(byte[] input) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(input);
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) sb.append(String.format("%02X", b));
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    static String encodePublicKeyPem(PublicKey key) {
        return "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(key.getEncoded())
                + "\n-----END PUBLIC KEY-----";
    }

    static PublicKey decodePublicKey(String pem) {
        try {
            String stripped = pem
                    .replace("-----BEGIN PUBLIC KEY-----", "")
                    .replace("-----END PUBLIC KEY-----", "")
                    .replaceAll("\\s", "");
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(stripped)));
        } catch (Exception e) {
            throw new IllegalStateException("Cannot decode public key PEM", e);
        }
    }
}
