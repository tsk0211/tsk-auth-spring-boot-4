package dev.tsk.auth.autoconfigure.properties;

/**
 * Settings bound through {@link dev.tsk.auth.autoconfigure.AuthProperties.Ids}; use that type in application code.
 */
public class IdsSettings {
    /**
     * Base64, at least 16 bytes. Blank = a key built into the library, so ids decode the same on
     * every instance with no setup. Not the master secret on purpose: rotating that must not
     * touch ids. Changing this later only makes the decoded time of already-issued ids wrong.
     */
    private String timeKey;

    public String getTimeKey() { return timeKey; }
    public void setTimeKey(String timeKey) { this.timeKey = timeKey; }
}
