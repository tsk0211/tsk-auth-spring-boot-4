package dev.tsk.auth.provider.webauthn;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A software WebAuthn authenticator for tests: an EC P-256 key pair that answers the same JSON the browser
 * would pass to {@code navigator.credentials.create / get}, with real CBOR, authenticator data and
 * signatures, so the relying-party library does genuine verification. "none" attestation.
 */
final class SoftwareAuthenticator {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private final KeyPair keys;
    private final byte[] credentialId = new byte[32];
    private final String origin;
    long signatureCount;
    /** Set to answer with a different origin than the page's (a phishing page). */
    String originOverride;
    /** Set to report that the person was verified (fingerprint, face or PIN), as a passkey does. */
    boolean userVerifying;
    /** Set to answer assertions with the user handle stored at registration, as a discoverable passkey does. */
    boolean discoverable;
    /** The user handle the relying party gave at registration (base64url). */
    String userHandle;

    SoftwareAuthenticator(String origin) {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
            gen.initialize(new ECGenParameterSpec("secp256r1"));
            this.keys = gen.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        new SecureRandom().nextBytes(credentialId);
        this.origin = origin;
    }

    String credentialIdBase64Url() { return B64.encodeToString(credentialId); }

    /** @param creationJson what the provider returned as setup: {@code {"publicKey": {...}}} */
    String create(Map<String, Object> creationJson) {
        Map<String, Object> pk = map(creationJson.get("publicKey"));
        String challenge = (String) pk.get("challenge");
        String rpId = (String) map(pk.get("rp")).get("id");
        userHandle = (String) map(pk.get("user")).get("id");

        byte[] cose = cbor(orderedMap(1, 2, 3, -7, -1, 1, -2, unsigned32(x()), -3, unsigned32(y())));
        ByteBuffer authData = ByteBuffer.allocate(32 + 1 + 4 + 16 + 2 + credentialId.length + cose.length);
        authData.put(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
        authData.put((byte) (0x41 | uvFlag()));            // user present + attested credential data (+ verified)
        authData.putInt((int) signatureCount);
        authData.put(new byte[16]);                        // aaguid
        authData.putShort((short) credentialId.length);
        authData.put(credentialId);
        authData.put(cose);

        Map<String, Object> attestation = new LinkedHashMap<>();
        attestation.put("fmt", "none");
        attestation.put("attStmt", new LinkedHashMap<>());
        attestation.put("authData", authData.array());

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("attestationObject", B64.encodeToString(cbor(attestation)));
        response.put("clientDataJSON", B64.encodeToString(clientData("webauthn.create", challenge)));
        return credential(response);
    }

    /** @param requestJson what the provider returned as the challenge: {@code {"publicKey": {...}}} */
    String get(Map<String, Object> requestJson) {
        Map<String, Object> pk = map(requestJson.get("publicKey"));
        String challenge = (String) pk.get("challenge");
        String rpId = (String) pk.get("rpId");

        signatureCount++;
        ByteBuffer authData = ByteBuffer.allocate(32 + 1 + 4);
        authData.put(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
        authData.put((byte) (0x01 | uvFlag()));            // user present (+ verified)
        authData.putInt((int) signatureCount);

        byte[] clientData = clientData("webauthn.get", challenge);
        byte[] signed = concat(authData.array(), sha256(clientData));
        byte[] signature;
        try {
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initSign(keys.getPrivate());
            sig.update(signed);
            signature = sig.sign();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("authenticatorData", B64.encodeToString(authData.array()));
        response.put("clientDataJSON", B64.encodeToString(clientData));
        response.put("signature", B64.encodeToString(signature));
        if (discoverable && userHandle != null) response.put("userHandle", userHandle);
        return credential(response);
    }

    /** The same assertion with its signature flipped, to prove the signature is really checked. */
    static String tamper(String assertionJson) {
        try {
            Map<String, Object> m = JSON.readValue(assertionJson, new TypeReference<>() { });
            Map<String, Object> response = map(m.get("response"));
            byte[] sig = Base64.getUrlDecoder().decode((String) response.get("signature"));
            sig[sig.length - 1] ^= 0x01;
            response.put("signature", B64.encodeToString(sig));
            return JSON.writeValueAsString(m);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // ── internals ───────────────────────────────────────────────────────────────

    private int uvFlag() { return userVerifying ? 0x04 : 0; }

    private String credential(Map<String, Object> response) {
        Map<String, Object> cred = new LinkedHashMap<>();
        cred.put("type", "public-key");
        cred.put("id", credentialIdBase64Url());
        cred.put("rawId", credentialIdBase64Url());
        cred.put("response", response);
        cred.put("clientExtensionResults", new LinkedHashMap<>());
        try {
            return JSON.writeValueAsString(cred);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private byte[] clientData(String type, String challenge) {
        Map<String, Object> cd = new LinkedHashMap<>();
        cd.put("type", type);
        cd.put("challenge", challenge);
        cd.put("origin", originOverride != null ? originOverride : origin);
        cd.put("crossOrigin", false);
        try {
            return JSON.writeValueAsBytes(cd);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private BigInteger x() { return ((ECPublicKey) keys.getPublic()).getW().getAffineX(); }
    private BigInteger y() { return ((ECPublicKey) keys.getPublic()).getW().getAffineY(); }

    private static byte[] unsigned32(BigInteger v) {
        byte[] raw = v.toByteArray();
        byte[] out = new byte[32];
        int copy = Math.min(raw.length, 32);
        System.arraycopy(raw, raw.length - copy, out, 32 - copy, copy);
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) { return (Map<String, Object>) o; }

    private static Map<Object, Object> orderedMap(Object... kv) {
        Map<Object, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) m.put(kv[i], kv[i + 1]);
        return m;
    }

    private static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    // ── a minimal CBOR encoder: ints, byte strings, text, maps ────────────────────

    private static byte[] cbor(Object value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        write(out, value);
        return out.toByteArray();
    }

    private static void write(ByteArrayOutputStream out, Object v) {
        if (v instanceof Integer i) {
            if (i >= 0) head(out, 0, i); else head(out, 1, -1 - i);
        } else if (v instanceof byte[] b) {
            head(out, 2, b.length);
            out.writeBytes(b);
        } else if (v instanceof String s) {
            byte[] b = s.getBytes(StandardCharsets.UTF_8);
            head(out, 3, b.length);
            out.writeBytes(b);
        } else if (v instanceof Map<?, ?> m) {
            head(out, 5, m.size());
            m.forEach((k, val) -> { write(out, k); write(out, val); });
        } else if (v instanceof List<?> l) {
            head(out, 4, l.size());
            l.forEach(e -> write(out, e));
        } else {
            throw new IllegalArgumentException("cannot encode " + v);
        }
    }

    private static void head(ByteArrayOutputStream out, int major, long n) {
        int m = major << 5;
        if (n < 24) {
            out.write(m | (int) n);
        } else if (n < 256) {
            out.write(m | 24);
            out.write((int) n);
        } else if (n < 65536) {
            out.write(m | 25);
            out.write((int) (n >> 8));
            out.write((int) n);
        } else {
            out.write(m | 26);
            out.write((int) (n >> 24));
            out.write((int) (n >> 16));
            out.write((int) (n >> 8));
            out.write((int) n);
        }
    }
}
