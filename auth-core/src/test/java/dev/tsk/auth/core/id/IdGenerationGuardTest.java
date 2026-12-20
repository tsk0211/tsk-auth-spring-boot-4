package dev.tsk.auth.core.id;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Keeps ids going through {@code IdGenerator}: no module may mint an id with
 * {@code UUID.randomUUID()}, and only the files below (secret and token generators, which are
 * credentials rather than identifiers) may create their own {@code SecureRandom}.
 *
 * Add a file to an allow-list only for a secret (token, key, code) and say why.
 */
class IdGenerationGuardTest {

    /** Files that create secrets/tokens, not ids. */
    private static final Set<String> SECURE_RANDOM_ALLOWED = Set.of(
            "auth-core/src/main/java/dev/tsk/auth/core/id/TskIdGenerator.java",
            "auth-core/src/main/java/dev/tsk/auth/core/util/SecureTokens.java",
            "auth-mailer/src/main/java/dev/tsk/auth/mailer/verification/ChallengeHandles.java",
            "auth-mailer/src/main/java/dev/tsk/auth/mailer/verification/VerificationCodes.java",
            "auth-mailer/src/main/java/dev/tsk/auth/mailer/support/Tokens.java",
            "auth-core/src/main/java/dev/tsk/auth/core/mfa/BackupCodes.java",
            "auth-autoconfigure/src/main/java/dev/tsk/auth/autoconfigure/crypto/MasterSecretEncryptor.java",
            "auth-autoconfigure/src/main/java/dev/tsk/auth/autoconfigure/crypto/AesGcmCookieEncryptor.java",
            // the random AES data key and nonce prefix of each audit archive file: key material, not an identifier
            "auth-audit/src/main/java/dev/tsk/auth/audit/archive/ArchiveWriter.java",
            "auth-provider-m2m/src/main/java/dev/tsk/auth/provider/m2m/ClientCredentialsService.java",
            "auth-provider-m2m/src/main/java/dev/tsk/auth/provider/m2m/ApiKeyService.java",
            // the random 12-byte AES-GCM IV for each sealed outbox payload: a nonce, not an identifier
            "tsk-email/src/main/java/dev/tsk/email/outbox/AesGcmPayloadSeal.java");

    /** No file may use UUID.randomUUID(): ids come from IdGenerator, secrets from SecureTokens. */
    private static final Set<String> UUID_ALLOWED = Set.of(
            // tsk-email is a standalone library with no dependency on auth-core, so it cannot reach IdGenerator.
            // The outbox id only names a queued email (and is sent in its X-Tsk-Outbox-Id header); it is not a secret.
            "tsk-email/src/main/java/dev/tsk/email/outbox/EmailOutbox.java",
            // tsk-payments is standalone too (no auth-core). This is only the default PaymentIdGenerator: an app can
            // replace the bean. The payment id names an order at the gateway; it is not a secret.
            "tsk-payments/src/main/java/dev/tsk/payments/service/TskPaymentIdGenerator.java");

    @Test
    void noModuleMintsIdsOutsideTheIdGenerator() throws IOException {
        Path root = Paths.get("..").toAbsolutePath().normalize();
        List<Path> mainSources = mainSources(root);
        assertThat(mainSources).as("main sources found under " + root).isNotEmpty();

        List<String> violations = new ArrayList<>();
        for (Path file : mainSources) {
            String relative = root.relativize(file).toString().replace('\\', '/');
            String text = Files.readString(file);
            if (text.contains("UUID.randomUUID") && !UUID_ALLOWED.contains(relative)) {
                violations.add(relative + " uses UUID.randomUUID(); use IdAssigner/IdGenerator");
            }
            if (text.contains("new SecureRandom") && !SECURE_RANDOM_ALLOWED.contains(relative)) {
                violations.add(relative + " creates its own SecureRandom; ids come from IdGenerator");
            }
        }
        assertThat(violations).isEmpty();
    }

    private static List<Path> mainSources(Path root) throws IOException {
        List<Path> files = new ArrayList<>();
        try (Stream<Path> modules = Files.list(root)) {
            for (Path module : (Iterable<Path>) modules::iterator) {
                String name = module.getFileName().toString();
                if (name.equals("sample") || name.equals("docs") || name.startsWith(".")) continue;
                Path src = module.resolve("src/main/java");
                if (!Files.isDirectory(src)) continue;
                try (Stream<Path> walk = Files.walk(src)) {
                    walk.filter(p -> p.toString().endsWith(".java")).forEach(files::add);
                }
            }
        }
        return files;
    }
}
