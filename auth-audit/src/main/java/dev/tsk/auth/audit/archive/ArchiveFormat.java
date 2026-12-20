package dev.tsk.auth.audit.archive;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;

/**
 * The layout of an archive file and the cryptography of its chunks.
 *
 * <pre>
 *   "TSKAUDIT" | version(1) | headerLength(4) | header (JSON: month, key id, wrapped data key, nonce prefix, chunk size)
 *   chunk*     : length(4) | AES-256-GCM(ciphertext + tag)           the chunks hold gzip( one JSON entry per line )
 *   footer     : manifestLength(4) | manifest (JSON) | signatureLength(4) | signature | footerLength(4) | "TSKEND"
 * </pre>
 *
 * Every chunk is authenticated on its own and bound to its position: the IV is the file's random prefix and the chunk number,
 * and the authenticated data holds the hash of the header, the chunk number and whether it is the last chunk. So a chunk cannot
 * be changed, moved, copied from another file, repeated, or cut off the end without the decryption failing.
 */
final class ArchiveFormat {

    static final byte[] MAGIC = "TSKAUDIT".getBytes(StandardCharsets.US_ASCII);
    static final byte[] END_MAGIC = "TSKEND".getBytes(StandardCharsets.US_ASCII);
    static final int VERSION = 1;
    static final int DEFAULT_CHUNK_SIZE = 1 << 20;
    static final int TAG_BITS = 128;
    static final int NONCE_PREFIX_BYTES = 4;
    static final int MAX_HEADER = 64 * 1024;
    static final int MAX_FOOTER_PART = 1024 * 1024;

    private ArchiveFormat() {}

    static byte[] iv(byte[] noncePrefix, long counter) {
        return ByteBuffer.allocate(12).put(noncePrefix).putLong(counter).array();
    }

    static byte[] aad(byte[] headerSha256, long counter, boolean last) {
        return ByteBuffer.allocate(headerSha256.length + 9).put(headerSha256).putLong(counter).put((byte) (last ? 1 : 0)).array();
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new ArchiveException("SHA-256 is not available", e);
        }
    }

    static byte[] encryptChunk(byte[] dataKey, byte[] noncePrefix, byte[] headerSha, long counter, boolean last, byte[] plain, int length) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(dataKey, "AES"), new GCMParameterSpec(TAG_BITS, iv(noncePrefix, counter)));
            cipher.updateAAD(aad(headerSha, counter, last));
            return cipher.doFinal(plain, 0, length);
        } catch (GeneralSecurityException e) {
            throw new ArchiveException("Could not encrypt an archive chunk", e);
        }
    }

    static byte[] decryptChunk(byte[] dataKey, byte[] noncePrefix, byte[] headerSha, long counter, boolean last, byte[] cipherText) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(dataKey, "AES"), new GCMParameterSpec(TAG_BITS, iv(noncePrefix, counter)));
            cipher.updateAAD(aad(headerSha, counter, last));
            return cipher.doFinal(cipherText);
        } catch (GeneralSecurityException e) {
            throw new ArchiveException("The archive is damaged or has been changed: chunk " + counter + " does not authenticate", e);
        }
    }
}
