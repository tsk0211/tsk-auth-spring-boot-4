package dev.tsk.auth.audit.archive;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Signing inside HashiCorp Vault: what is sent, what is accepted back, and that a refusal is an error, not a silent unsigned file. */
class VaultTransitSignerTest {

    private HttpServer server;
    private KeyPair vaultKey;
    private final AtomicReference<String> path = new AtomicReference<>();
    private final AtomicReference<String> token = new AtomicReference<>();
    private final AtomicReference<String> namespace = new AtomicReference<>();
    private final AtomicReference<JsonNode> body = new AtomicReference<>();
    private volatile int status = 200;
    private volatile String reply;

    @BeforeEach
    void start() throws Exception {
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(256);
        vaultKey = ec.generateKeyPair();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            path.set(exchange.getRequestURI().getPath());
            token.set(exchange.getRequestHeaders().getFirst("X-Vault-Token"));
            namespace.set(exchange.getRequestHeaders().getFirst("X-Vault-Namespace"));
            body.set(new ObjectMapper().readTree(exchange.getRequestBody().readAllBytes()));
            byte[] answer;
            try {
                answer = (reply != null ? reply : signed(Base64.getDecoder().decode(body.get().get("input").asText()))).getBytes(StandardCharsets.UTF_8);
            } catch (Exception e) {
                throw new IOException(e);
            }
            exchange.sendResponseHeaders(status, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    /** What Vault would answer: its own signature over the input, in the "vault:v1:..." form, DER encoded. */
    private String signed(byte[] input) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(vaultKey.getPrivate());
        s.update(input);
        return "{\"data\":{\"signature\":\"vault:v1:" + Base64.getEncoder().encodeToString(s.sign()) + "\"}}";
    }

    private VaultTransitSigner signer(String ns) {
        return new VaultTransitSigner("http://127.0.0.1:" + server.getAddress().getPort() + "/", "transit", "audit-signing",
                "SHA256withECDSA", "vault:transit/audit-signing:v1", ns, () -> "s.the-token", null);
    }

    @Test
    void theManifestGoesToVaultAndTheSignatureComesBackVerifiable() throws Exception {
        byte[] manifest = "{\"month\":\"2026-03\"}".getBytes(StandardCharsets.UTF_8);

        byte[] signature = signer(null).sign(manifest);

        assertThat(path.get()).isEqualTo("/v1/transit/sign/audit-signing/sha2-256");
        assertThat(token.get()).isEqualTo("s.the-token");
        assertThat(namespace.get()).isNull();
        assertThat(body.get().get("input").asText()).isEqualTo(Base64.getEncoder().encodeToString(manifest));
        assertThat(body.get().get("marshaling_algorithm").asText()).isEqualTo("asn1");
        Signature verify = Signature.getInstance("SHA256withECDSA");
        verify.initVerify(vaultKey.getPublic());
        verify.update(manifest);
        assertThat(verify.verify(signature)).isTrue();
    }

    @Test
    void anArchiveSignedInVaultVerifiesWithOnlyThePublicKey() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("vault-archive");
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        KeyPair enc = rsa.generateKeyPair();

        ArchiveWriter.write(dir.resolve("a.tska"), "2026-03", enc.getPublic(), "enc-1", 4096, null, signer(null),
                sink -> ArchiveFormatTest.entries(10).forEach(sink));

        assertThat(ArchiveReader.verify(dir.resolve("a.tska"), vaultKey.getPublic(), null, null).valid()).isTrue();
    }

    @Test
    void aNamespaceIsSentWhenConfigured() {
        signer("team-a").sign(new byte[] {1, 2, 3});

        assertThat(namespace.get()).isEqualTo("team-a");
    }

    @Test
    void rsaKeysAskForPkcs1BecauseVaultDefaultsToPss() {
        VaultTransitSigner rsa = new VaultTransitSigner("http://127.0.0.1:" + server.getAddress().getPort(), "transit", "k",
                "SHA256withRSA", "k1", null, () -> "t", null);
        reply = "{\"data\":{\"signature\":\"vault:v1:" + Base64.getEncoder().encodeToString(new byte[] {9}) + "\"}}";

        rsa.sign(new byte[] {1});

        assertThat(body.get().get("signature_algorithm").asText()).isEqualTo("pkcs1v15");
        assertThat(body.get().has("marshaling_algorithm")).isFalse();
    }

    @Test
    void aRefusalIsAnErrorWithVaultsReasonAndNeverAnUnsignedResult() {
        status = 403;
        reply = "{\"errors\":[\"1 error occurred:\\n\\t* permission denied\"]}";

        assertThatThrownBy(() -> signer(null).sign(new byte[] {1}))
                .isInstanceOf(ArchiveException.class).hasMessageContaining("HTTP 403").hasMessageContaining("permission denied");
    }

    @Test
    void anAnswerInAnUnknownFormIsAnError() {
        reply = "{\"data\":{\"signature\":\"not-a-vault-signature\"}}";

        assertThatThrownBy(() -> signer(null).sign(new byte[] {1})).isInstanceOf(ArchiveException.class);
    }

    @Test
    void anUnreachableVaultIsAnErrorTheJobCanRetry() {
        server.stop(0);

        assertThatThrownBy(() -> signer(null).sign(new byte[] {1})).isInstanceOf(ArchiveException.class).hasMessageContaining("Vault");
    }
}
