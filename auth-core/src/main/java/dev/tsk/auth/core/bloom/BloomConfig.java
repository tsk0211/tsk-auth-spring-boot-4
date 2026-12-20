package dev.tsk.auth.core.bloom;

/**
 * The size of a Bloom filter: {@code bits} (the container) and {@code hashes} (k, how many bits one item sets).
 *
 * <p>Choosing them: for n items, the chance that an item that was never added is reported as "maybe" is about
 * {@code (1 - e^(-k*n/bits))^k}. It is lowest for {@code k = (bits / n) * ln 2}. With the defaults
 * (16,777,216 bits = 2 MiB, k = 7) the rate stays under 1% up to roughly 1.7 million names and under 0.1% up to about
 * 1 million. A false positive costs one ordinary database lookup, so there is no wrong answer at any size, only fewer
 * lookups avoided when the filter is too small for the data.
 */
public record BloomConfig(long bits, int hashes) {

    public static final long MIN_BITS = 1_024;
    /** Redis bitmaps stop at 2^32 - 1 bits. */
    public static final long MAX_BITS = 4_294_967_295L;
    public static final int MAX_HASHES = 64;

    public static final BloomConfig DEFAULT = new BloomConfig(16_777_216L, 7);

    public BloomConfig {
        if (bits < MIN_BITS || bits > MAX_BITS) {
            throw new IllegalArgumentException("Bloom filter bits must be between " + MIN_BITS + " and " + MAX_BITS + ", not " + bits);
        }
        if (hashes < 1 || hashes > MAX_HASHES) {
            throw new IllegalArgumentException("Bloom filter hashes must be between 1 and " + MAX_HASHES + ", not " + hashes);
        }
    }

    /** The expected false-positive rate once {@code items} distinct items have been added. */
    public double falsePositiveRate(long items) {
        if (items <= 0) return 0.0;
        double fraction = 1.0 - Math.exp(-((double) hashes * items) / bits);
        return Math.pow(fraction, hashes);
    }

    /** The positions of the bits one item sets or tests. */
    public long[] positions(String item) {
        return BloomHashing.positions(item, hashes, bits);
    }
}
