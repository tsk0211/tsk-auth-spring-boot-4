package dev.tsk.auth.audit.archive;

import com.fasterxml.jackson.databind.JsonNode;

import javax.crypto.Cipher;
import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.zip.GZIPInputStream;

/**
 * Checks and reads the archives {@link ArchiveWriter} makes. Checking needs only the signing key's public half; reading needs
 * the private key the archive was encrypted for. This is what the future viewer tool is built on, and what an auditor runs by
 * hand to prove a file has not been touched.
 */
public final class ArchiveReader {

    private static final Set<String> SIGNATURE_ALGORITHMS = Set.of("SHA256withECDSA", "SHA256withRSA");

    /** The outcome of {@link #verify}: {@code valid} only when every check passed. */
    public record Verification(boolean valid, List<String> problems, ArchiveManifest manifest) {}

    /** The parsed footer. A plain holder rather than a record: it carries arrays and is never compared. */
    private static final class Footer {
        private final long bodyEnd;
        private final byte[] manifestBytes;
        private final byte[] signature;

        Footer(long bodyEnd, byte[] manifestBytes, byte[] signature) {
            this.bodyEnd = bodyEnd;
            this.manifestBytes = manifestBytes;
            this.signature = signature;
        }

        long bodyEnd() { return bodyEnd; }
        byte[] manifestBytes() { return manifestBytes; }
        byte[] signature() { return signature; }
    }

    private ArchiveReader() {}

    /**
     * @param signingKey            the public key that must have signed the manifest; null skips the signature check
     * @param expectedFileSha256    the file's hash as the register recorded it; null skips that check
     * @param expectedManifestSha256 the manifest's hash as the register recorded it; null skips that check
     */
    public static Verification verify(Path file, PublicKey signingKey, String expectedFileSha256, String expectedManifestSha256) {
        List<String> problems = new ArrayList<>();
        ArchiveManifest manifest = null;
        try {
            Footer footer = footer(file);
            manifest = ArchiveWriter.MAPPER.readValue(footer.manifestBytes(), ArchiveManifest.class);

            if (signingKey != null) {
                if (!SIGNATURE_ALGORITHMS.contains(String.valueOf(manifest.signatureAlgorithm()))) {
                    problems.add("The manifest names a signature algorithm that is not accepted: " + manifest.signatureAlgorithm());
                } else if (!signatureValid(signingKey, manifest.signatureAlgorithm(), footer.manifestBytes(), footer.signature())) {
                    problems.add("The signature does not match the manifest and the signing key");
                }
            }
            String body = sha256Range(file, footer.bodyEnd());
            if (!body.equals(manifest.bodySha256())) problems.add("The content of the file does not match its manifest (it was changed)");
            if (expectedFileSha256 != null && !expectedFileSha256.equalsIgnoreCase(ArchiveWriter.sha256Of(file))) {
                problems.add("The file does not match the hash recorded for it in the register");
            }
            if (expectedManifestSha256 != null
                    && !expectedManifestSha256.equalsIgnoreCase(HexFormat.of().formatHex(ArchiveFormat.sha256(footer.manifestBytes())))) {
                problems.add("The manifest does not match the hash recorded for it in the register");
            }
        } catch (ArchiveException | IOException e) {
            problems.add(e.getMessage());
        }
        return new Verification(problems.isEmpty(), List.copyOf(problems), manifest);
    }

    /** The manifest as written in the file, without any check. Use {@link #verify} before trusting it. */
    public static ArchiveManifest manifest(Path file) {
        try {
            return ArchiveWriter.MAPPER.readValue(footer(file).manifestBytes(), ArchiveManifest.class);
        } catch (IOException e) {
            throw new ArchiveException("Cannot read the manifest of " + file + ": " + e.getMessage(), e);
        }
    }

    /**
     * Decrypts the archive and hands over its entries, one JSON object per line, newest first. Every chunk is authenticated, and
     * at the end the entries are compared with the manifest (their number and their hash), so a file that was changed or cut
     * never reads as complete.
     *
     * @param signingKey if given, the signature is checked first and a failure stops the read
     * @return the number of entries
     */
    public static long read(Path file, PrivateKey encryptionKey, PublicKey signingKey, Consumer<String> line) {
        Footer footer;
        try {
            footer = footer(file);
        } catch (IOException e) {
            throw new ArchiveException("Cannot read " + file + ": " + e.getMessage(), e);
        }
        ArchiveManifest manifest;
        try {
            manifest = ArchiveWriter.MAPPER.readValue(footer.manifestBytes(), ArchiveManifest.class);
        } catch (IOException e) {
            throw new ArchiveException("The manifest is unreadable: " + e.getMessage(), e);
        }
        if (signingKey != null) {
            Verification v = verify(file, signingKey, null, null);
            if (!v.valid()) throw new ArchiveException("The archive failed verification: " + String.join("; ", v.problems()));
        }
        try (InputStream raw = Files.newInputStream(file)) {
            DataInputStream in = new DataInputStream(raw);
            byte[] magic = new byte[ArchiveFormat.MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(magic, ArchiveFormat.MAGIC)) throw new ArchiveException("This is not an audit archive");
            int version = in.readUnsignedByte();
            if (version != ArchiveFormat.VERSION) throw new ArchiveException("Unsupported archive version " + version);
            int headerLength = in.readInt();
            if (headerLength <= 0 || headerLength > ArchiveFormat.MAX_HEADER) throw new ArchiveException("The archive header is damaged");
            byte[] headerBytes = new byte[headerLength];
            in.readFully(headerBytes);
            JsonNode header = ArchiveWriter.MAPPER.readTree(headerBytes);
            byte[] dataKey = unwrap(encryptionKey, Base64.getDecoder().decode(header.path("wrappedKey").asText()));
            byte[] noncePrefix = Base64.getDecoder().decode(header.path("noncePrefix").asText());
            byte[] headerSha = ArchiveFormat.sha256(headerBytes);
            long start = (long) magic.length + 1 + 4 + headerLength;

            InputStream chunks = new ChunkedDecryptingStream(in, start, footer.bodyEnd(), dataKey, noncePrefix, headerSha);
            MessageDigest plain = MessageDigest.getInstance("SHA-256");
            long rows = 0;
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                    new DigestInputStream(new GZIPInputStream(chunks), plain), StandardCharsets.UTF_8))) {
                for (String l; (l = reader.readLine()) != null; ) {
                    line.accept(l);
                    rows++;
                }
            }
            if (rows != manifest.rowCount()) {
                throw new ArchiveException("The archive holds " + rows + " entries but its manifest says " + manifest.rowCount());
            }
            if (!HexFormat.of().formatHex(plain.digest()).equals(manifest.plaintextSha256())) {
                throw new ArchiveException("The entries do not match the hash in the manifest");
            }
            return rows;
        } catch (IOException | GeneralSecurityException e) {
            throw new ArchiveException("Cannot read the archive " + file + ": " + e.getMessage(), e);
        }
    }

    // ── file structure ──────────────────────────────────────────────────────────

    private static Footer footer(Path file) throws IOException {
        try (RandomAccessFile f = new RandomAccessFile(file.toFile(), "r")) {
            long size = f.length();
            int tail = 4 + ArchiveFormat.END_MAGIC.length;
            if (size < ArchiveFormat.MAGIC.length + 1 + 4 + tail) throw new ArchiveException("This is not an audit archive (too short)");
            f.seek(size - ArchiveFormat.END_MAGIC.length);
            byte[] end = new byte[ArchiveFormat.END_MAGIC.length];
            f.readFully(end);
            if (!Arrays.equals(end, ArchiveFormat.END_MAGIC)) throw new ArchiveException("The archive is cut short or damaged at its end");
            f.seek(size - tail);
            int footerLength = f.readInt();
            long footerStart = size - tail - footerLength;
            if (footerLength < 8 || footerStart < ArchiveFormat.MAGIC.length + 1 + 4) throw new ArchiveException("The archive footer is damaged");
            f.seek(footerStart);
            int manifestLength = f.readInt();
            if (manifestLength <= 0 || manifestLength > ArchiveFormat.MAX_FOOTER_PART || manifestLength > footerLength) {
                throw new ArchiveException("The archive manifest is damaged");
            }
            byte[] manifest = new byte[manifestLength];
            f.readFully(manifest);
            int signatureLength = f.readInt();
            if (signatureLength <= 0 || signatureLength > ArchiveFormat.MAX_FOOTER_PART || 4 + manifestLength + 4 + signatureLength != footerLength) {
                throw new ArchiveException("The archive signature is damaged");
            }
            byte[] signature = new byte[signatureLength];
            f.readFully(signature);
            return new Footer(footerStart, manifest, signature);
        }
    }

    private static String sha256Range(Path file, long length) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[64 * 1024];
            long left = length;
            while (left > 0) {
                int n = in.read(buffer, 0, (int) Math.min(buffer.length, left));
                if (n < 0) throw new EOFException("The archive is shorter than its footer says");
                digest.update(buffer, 0, n);
                left -= n;
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (GeneralSecurityException e) {
            throw new ArchiveException("SHA-256 is not available", e);
        }
    }

    private static boolean signatureValid(PublicKey key, String algorithm, byte[] data, byte[] signature) {
        try {
            Signature s = Signature.getInstance(algorithm);
            s.initVerify(key);
            s.update(data);
            return s.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static byte[] unwrap(PrivateKey key, byte[] wrapped) {
        try {
            Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            cipher.init(Cipher.DECRYPT_MODE, key);
            return cipher.doFinal(wrapped);
        } catch (GeneralSecurityException e) {
            throw new ArchiveException("This is not the key the archive was encrypted for", e);
        }
    }

    /** Reads the chunks one by one, authenticating each; the chunk that ends exactly at the footer is the one marked as last. */
    private static final class ChunkedDecryptingStream extends InputStream {
        private final DataInputStream in;
        private final long bodyEnd;
        private final byte[] dataKey;
        private final byte[] noncePrefix;
        private final byte[] headerSha;
        private long position;
        private long counter;
        private byte[] current = new byte[0];
        private int offset;
        private boolean done;

        ChunkedDecryptingStream(DataInputStream in, long start, long bodyEnd, byte[] dataKey, byte[] noncePrefix, byte[] headerSha) {
            this.in = in;
            this.position = start;
            this.bodyEnd = bodyEnd;
            this.dataKey = dataKey;
            this.noncePrefix = noncePrefix;
            this.headerSha = headerSha;
        }

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            int n = read(one, 0, 1);
            return n < 0 ? -1 : one[0] & 0xff;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            while (offset >= current.length) {
                if (done) return -1;
                nextChunk();
            }
            int n = Math.min(len, current.length - offset);
            System.arraycopy(current, offset, b, off, n);
            offset += n;
            return n;
        }

        private void nextChunk() throws IOException {
            if (position >= bodyEnd) {
                done = true;
                return;
            }
            if (bodyEnd - position < 4) throw new ArchiveException("The archive is damaged: a chunk header is cut off");
            int length = in.readInt();
            if (length < ArchiveFormat.TAG_BITS / 8 || length > bodyEnd - position - 4) {
                throw new ArchiveException("The archive is damaged: chunk " + counter + " has an impossible length");
            }
            byte[] sealed = new byte[length];
            in.readFully(sealed);
            position += 4L + length;
            boolean last = position == bodyEnd;
            current = ArchiveFormat.decryptChunk(dataKey, noncePrefix, headerSha, counter, last, sealed);
            offset = 0;
            counter++;
            if (last) done = true;
        }
    }
}
