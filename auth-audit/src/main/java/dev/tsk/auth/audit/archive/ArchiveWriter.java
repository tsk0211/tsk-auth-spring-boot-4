package dev.tsk.auth.audit.archive;

import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import dev.tsk.auth.audit.AuditRows;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;

import javax.crypto.Cipher;
import java.io.BufferedOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.DigestOutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Consumer;
import java.util.zip.GZIPOutputStream;

/**
 * Writes one month of the audit trail as an encrypted, signed archive file (layout in {@link ArchiveFormat}).
 *
 * <p>Encryption: a random AES-256 key per file, wrapped with the RSA public key of whoever may read the archives (the
 * application can write archives but cannot read old ones). Integrity: the manifest, which holds the hash of everything before it,
 * is signed with the signer's private key, which the application never holds when a vault does the signing.
 */
public final class ArchiveWriter {

    static final ObjectMapper MAPPER = JsonMapper.builder().enable(MapperFeature.SORT_PROPERTIES_ALPHABETICALLY).build();
    private static final SecureRandom RANDOM = new SecureRandom();

    /** What was written: the manifest and signature that are in the file, and the hash and size of the whole file. */
    public record Result(ArchiveManifest manifest, byte[] manifestBytes, byte[] signature, String manifestSha256, String fileSha256,
                         long fileBytes) {

        @Override
        public boolean equals(Object other) {
            return this == other || (other instanceof Result o && java.util.Objects.equals(manifest, o.manifest) && java.util.Arrays.equals(manifestBytes, o.manifestBytes) && java.util.Arrays.equals(signature, o.signature) && java.util.Objects.equals(manifestSha256, o.manifestSha256) && java.util.Objects.equals(fileSha256, o.fileSha256) && fileBytes == o.fileBytes);
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(manifest, java.util.Arrays.hashCode(manifestBytes), java.util.Arrays.hashCode(signature), manifestSha256, fileSha256, fileBytes);
        }

        @Override
        public String toString() {
            return "Result[manifest=" + manifest + ", manifestSha256=" + manifestSha256 + ", fileSha256=" + fileSha256
                    + ", fileBytes=" + fileBytes + "]";
        }
    }

    private ArchiveWriter() {}

    /** Gets the entries to put in the archive, one {@code accept} call each (newest first). */
    public interface Producer {
        void produce(Consumer<AuditEntry> sink);
    }

    /**
     * @param target                  a file that does not exist yet
     * @param month                   {@code YYYY-MM}
     * @param encryptionKey           the RSA public key the archive is readable with; its private half stays elsewhere
     * @param previousManifestSha256  the previous archived month's manifest hash, or null for the first
     */
    public static Result write(Path target, String month, PublicKey encryptionKey, String encryptionKeyId, int chunkSize,
                               String previousManifestSha256, AuditSigner signer, Producer producer) {
        Result[] written = new Result[1];
        try (OutputStream file = Files.newOutputStream(target, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            MessageDigest body = MessageDigest.getInstance("SHA-256");
            DigestOutputStream out = new DigestOutputStream(new BufferedOutputStream(file, 64 * 1024), body);

            byte[] dataKey = new byte[32];
            byte[] noncePrefix = new byte[ArchiveFormat.NONCE_PREFIX_BYTES];
            RANDOM.nextBytes(dataKey);
            RANDOM.nextBytes(noncePrefix);

            Map<String, Object> header = new LinkedHashMap<>();
            header.put("formatVersion", ArchiveFormat.VERSION);
            header.put("month", month);
            header.put("encryptionKeyId", encryptionKeyId);
            header.put("wrappedKey", Base64.getEncoder().encodeToString(wrap(encryptionKey, dataKey)));
            header.put("noncePrefix", Base64.getEncoder().encodeToString(noncePrefix));
            header.put("chunkSize", chunkSize);
            byte[] headerBytes = MAPPER.writeValueAsBytes(header);
            byte[] headerSha = ArchiveFormat.sha256(headerBytes);

            DataOutputStream data = new DataOutputStream(out);
            data.write(ArchiveFormat.MAGIC);
            data.writeByte(ArchiveFormat.VERSION);
            data.writeInt(headerBytes.length);
            data.write(headerBytes);
            data.flush();

            ChunkedEncryptingStream encrypting = new ChunkedEncryptingStream(out, dataKey, noncePrefix, headerSha, chunkSize);
            GZIPOutputStream gzip = new GZIPOutputStream(encrypting, 64 * 1024);
            MessageDigest plain = MessageDigest.getInstance("SHA-256");
            long[] rows = {0};
            Instant[] newest = {null};
            Instant[] oldest = {null};
            producer.produce(entry -> {
                try {
                    byte[] line = (AuditRows.json(entry) + "\n").getBytes(StandardCharsets.UTF_8);
                    gzip.write(line);
                    plain.update(line);
                    rows[0]++;
                    if (newest[0] == null) newest[0] = entry.occurredAt();
                    oldest[0] = entry.occurredAt();
                } catch (IOException e) {
                    throw new ArchiveException("Could not write the archive: " + e.getMessage(), e);
                }
            });
            gzip.close();   // ends the compressor and, through the chunk stream, writes the last chunk (the file stays open)
            out.flush();
            String bodySha = HexFormat.of().formatHex(body.digest());

            ArchiveManifest manifest = new ArchiveManifest(ArchiveFormat.VERSION, month, rows[0],
                    newest[0] == null ? null : newest[0].toString(), oldest[0] == null ? null : oldest[0].toString(),
                    HexFormat.of().formatHex(plain.digest()), bodySha, previousManifestSha256, signer.keyId(), encryptionKeyId,
                    signer.algorithm(), Instant.now().toString());
            byte[] manifestBytes = MAPPER.writeValueAsBytes(manifest);
            byte[] signature = signer.sign(manifestBytes);

            // the footer goes around the digest: the body hash covers what comes before it
            DataOutputStream footer = new DataOutputStream(new BufferedOutputStream(file, 4096));
            footer.writeInt(manifestBytes.length);
            footer.write(manifestBytes);
            footer.writeInt(signature.length);
            footer.write(signature);
            footer.writeInt(4 + manifestBytes.length + 4 + signature.length);
            footer.write(ArchiveFormat.END_MAGIC);
            footer.flush();
            file.flush();

            String manifestSha = HexFormat.of().formatHex(ArchiveFormat.sha256(manifestBytes));
            written[0] = new Result(manifest, manifestBytes, signature, manifestSha, null, 0);
        } catch (IOException | GeneralSecurityException e) {
            throw new ArchiveException("Could not write the archive " + target + ": " + e.getMessage(), e);
        }
        try {
            Result r = written[0];
            return new Result(r.manifest(), r.manifestBytes(), r.signature(), r.manifestSha256(), sha256Of(target), Files.size(target));
        } catch (IOException e) {
            throw new ArchiveException("Could not read back the archive " + target + ": " + e.getMessage(), e);
        }
    }

    /** SHA-256 of a whole file, read once. */
    public static String sha256Of(Path file) {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[64 * 1024];
            for (int n; (n = in.read(buffer)) > 0; ) digest.update(buffer, 0, n);
            return HexFormat.of().formatHex(digest.digest());
        } catch (IOException | GeneralSecurityException e) {
            throw new ArchiveException("Could not hash " + file + ": " + e.getMessage(), e);
        }
    }

    private static byte[] wrap(PublicKey key, byte[] dataKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(dataKey);
    }

    /** Collects the plaintext into chunks and writes each as an authenticated ciphertext chunk; the last one is marked as the last. */
    private static final class ChunkedEncryptingStream extends OutputStream {
        private final OutputStream out;
        private final byte[] dataKey;
        private final byte[] noncePrefix;
        private final byte[] headerSha;
        private final byte[] buffer;
        private int filled;
        private long counter;
        private boolean finished;

        ChunkedEncryptingStream(OutputStream out, byte[] dataKey, byte[] noncePrefix, byte[] headerSha, int chunkSize) {
            this.out = out;
            this.dataKey = dataKey;
            this.noncePrefix = noncePrefix;
            this.headerSha = headerSha;
            this.buffer = new byte[Math.max(16, chunkSize)];
        }

        @Override
        public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            while (len > 0) {
                if (filled == buffer.length) emit(false);   // only once more data arrives, so the final chunk is known to be the last
                int n = Math.min(len, buffer.length - filled);
                System.arraycopy(b, off, buffer, filled, n);
                filled += n;
                off += n;
                len -= n;
            }
        }

        void finish() throws IOException {
            if (finished) return;
            finished = true;
            emit(true);
        }

        private void emit(boolean last) throws IOException {
            byte[] sealed = ArchiveFormat.encryptChunk(dataKey, noncePrefix, headerSha, counter, last, buffer, filled);
            out.write(java.nio.ByteBuffer.allocate(4).putInt(sealed.length).array());
            out.write(sealed);
            counter++;
            filled = 0;
        }

        @Override
        public void close() throws IOException {
            finish();
        }
    }
}
