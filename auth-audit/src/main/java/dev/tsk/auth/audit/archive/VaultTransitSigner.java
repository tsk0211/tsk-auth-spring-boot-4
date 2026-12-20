package dev.tsk.auth.audit.archive;

import com.fasterxml.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Has HashiCorp Vault sign (the Transit secrets engine): the manifest goes to Vault, a signature comes back, and the private
 * key never leaves Vault. The application's Vault role needs only {@code update} on {@code transit/sign/<key>}, and Vault's audit
 * log records every use. Needs an {@code ecdsa-p256} (or {@code rsa-*}) key in a Transit mount.
 *
 * <p>The token is asked for on every call, so a token file that is renewed on disk (Vault Agent) keeps working.
 */
public final class VaultTransitSigner implements AuditSigner {

    private final String address;
    private final String mount;
    private final String keyName;
    private final String namespace;
    private final String keyId;
    private final String algorithm;
    private final Supplier<String> token;
    private final HttpClient http;

    /**
     * @param address    for example {@code https://vault.example.com:8200}
     * @param mount      the Transit mount, usually {@code transit}
     * @param algorithm  {@code SHA256withECDSA} for an ecdsa-p256 key, {@code SHA256withRSA} for an RSA key
     * @param keyId      names the key in the manifests; include a version if you rotate the Vault key
     * @param namespace  Vault Enterprise namespace, or null
     */
    public VaultTransitSigner(String address, String mount, String keyName, String algorithm, String keyId, String namespace,
                              Supplier<String> token, HttpClient http) {
        this.address = address.endsWith("/") ? address.substring(0, address.length() - 1) : address;
        this.mount = mount;
        this.keyName = keyName;
        this.algorithm = algorithm;
        this.keyId = keyId;
        this.namespace = namespace;
        this.token = token;
        this.http = http != null ? http : HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    }

    @Override public String keyId() { return keyId; }

    @Override public String algorithm() { return algorithm; }

    @Override
    public byte[] sign(byte[] data) {
        try {
            // ECDSA signatures are asked for DER encoded (asn1), the form Java verifies; for RSA keys Vault defaults to PSS, so
            // PKCS#1 v1.5 is asked for to match SHA256withRSA
            Map<String, String> fields = new java.util.LinkedHashMap<>();
            fields.put("input", Base64.getEncoder().encodeToString(data));
            if ("SHA256withRSA".equals(algorithm)) fields.put("signature_algorithm", "pkcs1v15");
            else fields.put("marshaling_algorithm", "asn1");
            String body = ArchiveWriter.MAPPER.writeValueAsString(fields);
            String path = "/v1/" + mount + "/sign/" + keyName + "/sha2-256";
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(address + path))
                    .timeout(Duration.ofSeconds(30))
                    .header("X-Vault-Token", token.get())
                    .header("Content-Type", "application/json");
            if (namespace != null && !namespace.isBlank()) request.header("X-Vault-Namespace", namespace);
            HttpResponse<String> response = http.send(request.POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() / 100 != 2) {
                throw new ArchiveException("Vault refused to sign (HTTP " + response.statusCode() + "): " + errors(response.body()));
            }
            String signature = ArchiveWriter.MAPPER.readTree(response.body()).path("data").path("signature").asText("");
            // "vault:v1:<base64>"
            int second = signature.indexOf(':', signature.indexOf(':') + 1);
            if (!signature.startsWith("vault:") || second < 0) throw new ArchiveException("Vault answered with a signature in a form that is not understood");
            return Base64.getDecoder().decode(signature.substring(second + 1));
        } catch (IOException e) {
            throw new ArchiveException("Could not reach Vault to sign: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ArchiveException("Interrupted while waiting for Vault", e);
        }
    }

    private static String errors(String body) {
        try {
            JsonNode errors = ArchiveWriter.MAPPER.readTree(body).path("errors");
            return errors.isArray() && !errors.isEmpty() ? errors.get(0).asText() : "no detail";
        } catch (IOException e) {
            return "no detail";
        }
    }
}
