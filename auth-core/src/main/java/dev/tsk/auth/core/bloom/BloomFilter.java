package dev.tsk.auth.core.bloom;

/**
 * A Bloom filter: a compact set that answers "definitely not in it" or "maybe in it", never wrongly the first.
 *
 * <p>Used in front of a database lookup. When {@link #mightContain} is false the item was never added, so the lookup can be
 * skipped (a username that is certainly free); when it is true the database decides, because a Bloom filter can report an
 * item it never saw (a false positive, at a rate set by its size and number of hashes, see {@link BloomConfig}).
 *
 * <p>Items cannot be removed. A filter that is behind the data (not filled with what already exists) would say "definitely
 * not" for things that are there, so the caller must fill it first and not trust it until it has.
 *
 * <p>Implementations compare items exactly as given; callers normalise (for usernames: trim and lower-case) before adding
 * and asking. Implementations must be thread-safe. One that cannot reach its store must fail safe: answer "maybe" from
 * {@link #mightContain} (so the database decides) and log, rather than throw.
 */
public interface BloomFilter {

    /** Adds the item. Adding it again changes nothing. */
    void add(String item);

    /** False: the item was certainly never added. True: it may have been (the caller must check the real source). */
    boolean mightContain(String item);

    /** What this filter is, for logs, for example {@code memory(bits=16777216, hashes=7)}. */
    String describe();
}
