package dev.tsk.auth.autoconfigure.properties;

/**
 * A Bloom filter in front of the username lookups ({@code tsk.auth.username-filter.*}): "is this username taken?" and
 * "sign in as this username" skip the database for names that were never used. See
 * {@code dev.tsk.auth.core.bloom.BloomConfig} for how to choose the size.
 */
public class UsernameFilterSettings {
    /** Switch the filter off to send every username lookup to the database. */
    private boolean enabled = true;
    /**
     * Where the filter lives. {@code auto} (default): Redis when a StringRedisTemplate bean exists, otherwise memory.
     * {@code memory}: this instance only, lost on restart. {@code redis}: shared by all instances, survives restarts.
     * {@code db}: shared and persistent in the table {@code tsk_auth_bloom_bit}, needs the JPA adapter's migration
     * and a JdbcTemplate (one row per set bit: about users x hashes rows).
     */
    private String store = "auto";
    /** The container: how many bits. The default is 16,777,216 (2 MiB), plenty for about a million usernames. */
    private long bits = 16_777_216L;
    /** k: how many bits one username sets. */
    private int hashes = 7;
    /** Names the filter in Redis and in the table, so several filters can share them. */
    private String name = "usernames";
    /**
     * Fill the filter from the existing users at start-up (in the background), and trust it only afterwards. Switch it
     * off only for a Redis or database filter that is already full; with {@code memory} it is refused, since an empty
     * filter would call every taken username free.
     */
    private boolean warmUp = true;
    /** How many users are read per page while filling. */
    private int warmUpPageSize = 500;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean v) { this.enabled = v; }
    public String getStore() { return store; }
    public void setStore(String v) { this.store = v; }
    public long getBits() { return bits; }
    public void setBits(long v) { this.bits = v; }
    public int getHashes() { return hashes; }
    public void setHashes(int v) { this.hashes = v; }
    public String getName() { return name; }
    public void setName(String v) { this.name = v; }
    public boolean isWarmUp() { return warmUp; }
    public void setWarmUp(boolean v) { this.warmUp = v; }
    public int getWarmUpPageSize() { return warmUpPageSize; }
    public void setWarmUpPageSize(int v) { this.warmUpPageSize = v; }
}
