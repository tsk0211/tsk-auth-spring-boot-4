package dev.tsk.auth.audit.archive;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;

/** Reads keys written as PEM: public keys as {@code BEGIN PUBLIC KEY} (X.509), private keys as {@code BEGIN PRIVATE KEY} (PKCS#8). */
public final class PemKeys {

    private PemKeys() {}

    /** The value itself when it is PEM text, or the content of the file when it is {@code file:/path} (or a bare path). */
    public static String read(String valueOrFile) {
        if (valueOrFile == null || valueOrFile.isBlank()) throw new ArchiveException("A key is required but none is configured");
        String v = valueOrFile.trim();
        if (v.startsWith("-----BEGIN")) return v;
        String path = v.startsWith("file:") ? v.substring("file:".length()) : v;
        try {
            return Files.readString(Path.of(path), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new ArchiveException("Cannot read the key file " + path + ": " + e.getMessage(), e);
        }
    }

    public static PublicKey publicKey(String pem) {
        byte[] der = der(pem, "PUBLIC KEY");
        for (String algorithm : new String[] {"EC", "RSA"}) {
            try {
                return KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(der));
            } catch (GeneralSecurityException ignored) {
                // try the next key type
            }
        }
        throw new ArchiveException("The public key is neither an EC nor an RSA key (expected PEM 'BEGIN PUBLIC KEY')");
    }

    public static PrivateKey privateKey(String pem) {
        byte[] der = der(pem, "PRIVATE KEY");
        for (String algorithm : new String[] {"EC", "RSA"}) {
            try {
                return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(der));
            } catch (GeneralSecurityException ignored) {
                // try the next key type
            }
        }
        throw new ArchiveException("The private key is neither an EC nor an RSA key (expected PEM 'BEGIN PRIVATE KEY', PKCS#8)");
    }

    /** A short, stable name for a public key: the first 16 hex characters of the SHA-256 of its encoding. */
    public static String fingerprint(PublicKey key) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(key.getEncoded())).substring(0, 16);
        } catch (GeneralSecurityException e) {
            throw new ArchiveException("SHA-256 is not available", e);
        }
    }

    private static byte[] der(String pem, String label) {
        String begin = "-----BEGIN " + label + "-----";
        String end = "-----END " + label + "-----";
        int a = pem.indexOf(begin);
        int b = pem.indexOf(end);
        if (a < 0 || b < 0) throw new ArchiveException("Expected a PEM block '" + begin + "'");
        String body = pem.substring(a + begin.length(), b).replaceAll("\\s", "");
        try {
            return Base64.getDecoder().decode(body);
        } catch (IllegalArgumentException e) {
            throw new ArchiveException("The key is not valid base64", e);
        }
    }
}
