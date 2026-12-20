package dev.tsk.auth.core.bloom;

import java.util.concurrent.atomic.AtomicLongArray;

/**
 * A Bloom filter in this JVM's memory: lock-free, and as large as {@link BloomConfig#bits()} / 8 bytes. It is per instance and
 * is lost on restart (it is filled again from the database at start-up); with several instances each has its own, so use the
 * Redis or database filter when more than one runs.
 */
public class InMemoryBloomFilter implements BloomFilter {

    /** The memory filter is capped at 2^31 - 1 bits (256 MiB); a bigger one belongs in Redis. */
    private static final long MAX_BITS_IN_MEMORY = 2_147_483_647L;

    private final BloomConfig config;
    private final AtomicLongArray words;

    public InMemoryBloomFilter(BloomConfig config) {
        if (config.bits() > MAX_BITS_IN_MEMORY) {
            throw new IllegalArgumentException("The in-memory Bloom filter holds at most " + MAX_BITS_IN_MEMORY
                    + " bits (256 MiB); use the Redis filter for more, not " + config.bits());
        }
        this.config = config;
        this.words = new AtomicLongArray((int) ((config.bits() + 63) / 64));
    }

    @Override
    public void add(String item) {
        for (long position : config.positions(item)) {
            long mask = 1L << (position & 63);
            words.accumulateAndGet((int) (position >>> 6), mask, (current, bit) -> current | bit);
        }
    }

    @Override
    public boolean mightContain(String item) {
        for (long position : config.positions(item)) {
            long mask = 1L << (position & 63);
            if ((words.get((int) (position >>> 6)) & mask) == 0) return false;
        }
        return true;
    }

    @Override
    public String describe() {
        return "memory(bits=" + config.bits() + ", hashes=" + config.hashes() + ")";
    }
}
