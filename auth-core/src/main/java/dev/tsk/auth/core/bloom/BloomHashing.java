package dev.tsk.auth.core.bloom;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Turns an item into {@code k} bit positions, the same way for every implementation (memory, Redis, database) so a
 * filter can be moved between them. One SHA-256 gives two 64-bit values and the rest are derived from them by
 * double hashing (Kirsch and Mitzenmacher), which keeps the false-positive rate of k independent hashes.
 */
public final class BloomHashing {

    private BloomHashing() {}

    public static long[] positions(String item, int hashes, long bits) {
        byte[] digest;
        try {
            digest = MessageDigest.getInstance("SHA-256").digest(item.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
        long h1 = toLong(digest, 0);
        long h2 = toLong(digest, 8) | 1L;          // odd: the steps cover the whole range
        long[] positions = new long[hashes];
        for (int i = 0; i < hashes; i++) {
            positions[i] = Math.floorMod(h1 + (long) i * h2, bits);
        }
        return positions;
    }

    private static long toLong(byte[] bytes, int offset) {
        long value = 0;
        for (int i = 0; i < 8; i++) value = (value << 8) | (bytes[offset + i] & 0xFF);
        return value;
    }
}
