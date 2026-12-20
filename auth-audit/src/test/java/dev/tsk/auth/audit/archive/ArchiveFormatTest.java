package dev.tsk.auth.audit.archive;

import com.fasterxml.jackson.databind.JsonNode;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The archive file must be unreadable without the key and impossible to change without being found out. These tests change it
 * in every way they can think of (every single byte, truncation, reordered or swapped chunks, another file's chunks) and expect
 * every one to be caught.
 */
class ArchiveFormatTest {

    static KeyPair encryption;
    static KeyPair signing;
    static AuditSigner signer;

    @BeforeAll
    static void keys() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        encryption = rsa.generateKeyPair();
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(256);
        signing = ec.generateKeyPair();
        signer = new LocalKeySigner(signing.getPrivate(), "test-sign-1");
    }

    @TempDir
    Path dir;

    static List<AuditEntry> entries(int n) {
        List<AuditEntry> list = new ArrayList<>();
        Instant t = Instant.parse("2026-03-31T23:00:00Z");
        for (int i = n - 1; i >= 0; i--) {   // newest first, like the store hands them over
            list.add(new AuditEntry(String.format("id-%06d", i), t.minusSeconds((long) (n - 1 - i) * 60), "USER_DELETED", "CRITICAL",
                    "U" + i, "ADMIN", "203.0.113." + (i % 250), "Mozilla/5.0 secret-device-" + i, true, Map.of("by", "ADMIN-" + i),
                    "ADMIN-" + i, "USER", "user.deleted", "user", "U" + i, null, "SUCCESS", "req-" + i, "sess-" + i, List.of()));
        }
        return list;
    }

    ArchiveWriter.Result write(String name, List<AuditEntry> rows, int chunk, String previous) {
        return ArchiveWriter.write(dir.resolve(name), "2026-03", encryption.getPublic(), "enc-1", chunk, previous, signer,
                sink -> rows.forEach(sink));
    }

    @Test
    void anArchiveRoundTripsAndEveryRowComesBackNewestFirst() {
        List<AuditEntry> rows = entries(3000);
        ArchiveWriter.Result r = write("a.tska", rows, 4096, null);   // many small chunks

        ArchiveReader.Verification v = ArchiveReader.verify(dir.resolve("a.tska"), signing.getPublic(), r.fileSha256(), r.manifestSha256());
        assertThat(v.problems()).isEmpty();
        assertThat(v.valid()).isTrue();
        assertThat(v.manifest().rowCount()).isEqualTo(3000);
        assertThat(v.manifest().month()).isEqualTo("2026-03");
        assertThat(v.manifest().signingKeyId()).isEqualTo("test-sign-1");
        assertThat(v.manifest().encryptionKeyId()).isEqualTo("enc-1");
        assertThat(v.manifest().firstOccurredAt()).isEqualTo(rows.get(0).occurredAt().toString());

        List<String> lines = new ArrayList<>();
        long count = ArchiveReader.read(dir.resolve("a.tska"), encryption.getPrivate(), signing.getPublic(), lines::add);
        assertThat(count).isEqualTo(3000);
        assertThat(lines).hasSize(3000);
        assertThat(lines.get(0)).contains("\"id\":\"id-002999\"");
        assertThat(lines.get(2999)).contains("\"id\":\"id-000000\"");
        assertThat(lines.get(7)).contains("secret-device-2992");   // the content is all there
    }

    @Test
    void theFileRevealsNothingWithoutTheKey() throws Exception {
        write("a.tska", entries(200), 4096, null);
        byte[] bytes = Files.readAllBytes(dir.resolve("a.tska"));
        String text = new String(bytes, StandardCharsets.ISO_8859_1);

        assertThat(text).doesNotContain("secret-device").doesNotContain("USER_DELETED").doesNotContain("203.0.113")
                .doesNotContain("ADMIN-").doesNotContain("id-0001");
        assertThat(bytes[0]).isEqualTo((byte) 'T');   // not a bare gzip or zip that opens in any tool
        assertThat(text.substring(0, 8)).isEqualTo("TSKAUDIT");
    }

    @Test
    void twoArchivesOfTheSameDataDiffer_noKeyOrNonceIsReused() throws Exception {
        write("a.tska", entries(100), 4096, null);
        write("b.tska", entries(100), 4096, null);

        byte[] a = Files.readAllBytes(dir.resolve("a.tska"));
        byte[] b = Files.readAllBytes(dir.resolve("b.tska"));
        assertThat(a).isNotEqualTo(b);
    }

    @Test
    void changingAnySingleByteAnywhereIsCaught() throws Exception {
        write("a.tska", entries(25), 512, null);
        Path original = dir.resolve("a.tska");
        byte[] bytes = Files.readAllBytes(original);
        assertThat(bytes.length).isLessThan(20_000);   // small enough to try every position

        List<Integer> missed = new ArrayList<>();
        for (int i = 0; i < bytes.length; i++) {
            byte[] changed = bytes.clone();
            changed[i] ^= 0x01;
            Path file = dir.resolve("changed.tska");
            Files.write(file, changed);
            if (ArchiveReader.verify(file, signing.getPublic(), null, null).valid()) missed.add(i);
        }
        assertThat(missed).as("positions where a changed byte went unnoticed (of " + bytes.length + ")").isEmpty();
    }

    @Test
    void aFileCutShortOrExtendedIsCaught() throws Exception {
        write("a.tska", entries(300), 1024, null);
        byte[] bytes = Files.readAllBytes(dir.resolve("a.tska"));

        for (int keep : new int[] {0, 5, 40, bytes.length / 2, bytes.length - 20, bytes.length - 11, bytes.length - 1}) {
            Path file = dir.resolve("cut.tska");
            Files.write(file, java.util.Arrays.copyOf(bytes, keep));
            assertThat(ArchiveReader.verify(file, signing.getPublic(), null, null).valid()).as("kept " + keep + " bytes").isFalse();
        }
        byte[] longer = java.util.Arrays.copyOf(bytes, bytes.length + 7);
        Files.write(dir.resolve("longer.tska"), longer);
        assertThat(ArchiveReader.verify(dir.resolve("longer.tska"), signing.getPublic(), null, null).valid()).isFalse();
    }

    @Test
    void removingTheLastChunkOrSwappingChunksIsCaughtEvenByTheDecryptionAlone() throws Exception {
        write("a.tska", entries(800), 1024, null);
        byte[] bytes = Files.readAllBytes(dir.resolve("a.tska"));
        List<int[]> chunks = chunks(bytes);   // [start, end) of each chunk including its length prefix
        assertThat(chunks.size()).isGreaterThan(3);

        // swap the first two chunks, keeping the footer as it was
        int[] c0 = chunks.get(0);
        int[] c1 = chunks.get(1);
        ByteBuffer swapped = ByteBuffer.wrap(bytes.clone());
        swapped.position(c0[0]);
        swapped.put(bytes, c1[0], c1[1] - c1[0]);
        swapped.put(bytes, c0[0], c0[1] - c0[0]);
        Files.write(dir.resolve("swapped.tska"), swapped.array());
        assertThatThrownBy(() -> ArchiveReader.read(dir.resolve("swapped.tska"), encryption.getPrivate(), null, l -> { }))
                .isInstanceOf(ArchiveException.class);

        // drop the last chunk and slide the footer up: the chunk before it was not sealed as the last one
        int[] last = chunks.get(chunks.size() - 1);
        byte[] dropped = new byte[bytes.length - (last[1] - last[0])];
        System.arraycopy(bytes, 0, dropped, 0, last[0]);
        System.arraycopy(bytes, last[1], dropped, last[0], bytes.length - last[1]);
        Files.write(dir.resolve("dropped.tska"), dropped);
        assertThatThrownBy(() -> ArchiveReader.read(dir.resolve("dropped.tska"), encryption.getPrivate(), null, l -> { }))
                .isInstanceOf(ArchiveException.class);
        assertThat(ArchiveReader.verify(dir.resolve("dropped.tska"), signing.getPublic(), null, null).valid()).isFalse();
    }

    @Test
    void chunksFromAnotherArchiveCannotBeGraftedIn() throws Exception {
        write("a.tska", entries(800), 1024, null);
        write("b.tska", entries(800), 1024, null);
        byte[] a = Files.readAllBytes(dir.resolve("a.tska"));
        byte[] b = Files.readAllBytes(dir.resolve("b.tska"));
        int[] ca = chunks(a).get(1);
        int[] cb = chunks(b).get(1);
        assertThat(ca[1] - ca[0]).isEqualTo(cb[1] - cb[0]);
        byte[] grafted = a.clone();
        System.arraycopy(b, cb[0], grafted, ca[0], cb[1] - cb[0]);
        Files.write(dir.resolve("grafted.tska"), grafted);

        assertThatThrownBy(() -> ArchiveReader.read(dir.resolve("grafted.tska"), encryption.getPrivate(), null, l -> { }))
                .isInstanceOf(ArchiveException.class);
    }

    @Test
    void theWrongKeysAreRefused() throws Exception {
        ArchiveWriter.Result r = write("a.tska", entries(50), 4096, null);
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        KeyPair other = rsa.generateKeyPair();
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(256);
        KeyPair otherSigning = ec.generateKeyPair();

        assertThatThrownBy(() -> ArchiveReader.read(dir.resolve("a.tska"), other.getPrivate(), null, l -> { }))
                .isInstanceOf(ArchiveException.class).hasMessageContaining("not the key");
        assertThat(ArchiveReader.verify(dir.resolve("a.tska"), otherSigning.getPublic(), null, null).valid()).isFalse();
        assertThatThrownBy(() -> ArchiveReader.read(dir.resolve("a.tska"), encryption.getPrivate(), otherSigning.getPublic(), l -> { }))
                .isInstanceOf(ArchiveException.class).hasMessageContaining("failed verification");
        assertThat(r.manifest().rowCount()).isEqualTo(50);
    }

    @Test
    void aFileThatDoesNotMatchTheRegistersHashesIsCaught() throws Exception {
        ArchiveWriter.Result r = write("a.tska", entries(50), 4096, null);

        assertThat(ArchiveReader.verify(dir.resolve("a.tska"), signing.getPublic(), r.fileSha256(), r.manifestSha256()).valid()).isTrue();
        ArchiveReader.Verification wrongFile = ArchiveReader.verify(dir.resolve("a.tska"), signing.getPublic(), "0".repeat(64), null);
        assertThat(wrongFile.valid()).isFalse();
        assertThat(wrongFile.problems()).anyMatch(p -> p.contains("register"));
        assertThat(ArchiveReader.verify(dir.resolve("a.tska"), signing.getPublic(), null, "f".repeat(64)).valid()).isFalse();
    }

    @Test
    void theMonthsAreChainedThroughTheManifestHash() {
        ArchiveWriter.Result first = write("m1.tska", entries(10), 4096, null);
        ArchiveWriter.Result second = write("m2.tska", entries(10), 4096, first.manifestSha256());

        assertThat(first.manifest().previousManifestSha256()).isNull();
        assertThat(second.manifest().previousManifestSha256()).isEqualTo(first.manifestSha256());
        assertThat(ArchiveReader.manifest(dir.resolve("m2.tska")).previousManifestSha256()).isEqualTo(first.manifestSha256());
    }

    @Test
    void aMonthWithNothingInItStillMakesAValidArchive() {
        write("empty.tska", List.of(), 4096, null);

        assertThat(ArchiveReader.verify(dir.resolve("empty.tska"), signing.getPublic(), null, null).valid()).isTrue();
        assertThat(ArchiveReader.read(dir.resolve("empty.tska"), encryption.getPrivate(), signing.getPublic(), l -> { })).isZero();
    }

    @Test
    void anArchiveIsNeverOverwritten() {
        write("a.tska", entries(5), 4096, null);

        assertThatThrownBy(() -> write("a.tska", entries(5), 4096, null)).isInstanceOf(ArchiveException.class);
    }

    @Test
    void notAnArchiveIsSaidSo() throws IOException {
        Files.writeString(dir.resolve("x.txt"), "just some text that is long enough to have a tail to look at, honestly");

        assertThat(ArchiveReader.verify(dir.resolve("x.txt"), signing.getPublic(), null, null).valid()).isFalse();
        assertThatThrownBy(() -> ArchiveReader.manifest(dir.resolve("x.txt"))).isInstanceOf(RuntimeException.class);
    }

    @Test
    void anRsaSigningKeyWorksToo() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        KeyPair rsaSigning = rsa.generateKeyPair();
        AuditSigner rsaSigner = new LocalKeySigner(rsaSigning.getPrivate(), "rsa-1");

        ArchiveWriter.write(dir.resolve("r.tska"), "2026-03", encryption.getPublic(), "enc-1", 4096, null, rsaSigner, sink -> entries(5).forEach(sink));

        assertThat(rsaSigner.algorithm()).isEqualTo("SHA256withRSA");
        assertThat(ArchiveReader.verify(dir.resolve("r.tska"), rsaSigning.getPublic(), null, null).valid()).isTrue();
    }

    @Test
    void theManifestCannotNameAWeakSignatureAlgorithm() throws Exception {
        write("a.tska", entries(5), 4096, null);
        JsonNode manifest = ArchiveWriter.MAPPER.valueToTree(ArchiveReader.manifest(dir.resolve("a.tska")));

        assertThat(manifest.path("signatureAlgorithm").asText()).isIn("SHA256withECDSA", "SHA256withRSA");
    }

    /** [start, end) of every chunk, read from the length prefixes. */
    private static List<int[]> chunks(byte[] bytes) {
        ByteBuffer b = ByteBuffer.wrap(bytes);
        b.position(ArchiveFormat.MAGIC.length + 1);
        int headerLength = b.getInt();
        int pos = ArchiveFormat.MAGIC.length + 1 + 4 + headerLength;
        int tail = 4 + ArchiveFormat.END_MAGIC.length;
        int footerLength = ByteBuffer.wrap(bytes, bytes.length - tail, 4).getInt();
        int bodyEnd = bytes.length - tail - footerLength;
        List<int[]> list = new ArrayList<>();
        while (pos < bodyEnd) {
            int length = ByteBuffer.wrap(bytes, pos, 4).getInt();
            list.add(new int[] {pos, pos + 4 + length});
            pos += 4 + length;
        }
        return list;
    }
}
