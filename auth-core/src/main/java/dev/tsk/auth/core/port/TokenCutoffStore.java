package dev.tsk.auth.core.port;

import java.time.Instant;
import java.util.Optional;

/**
 * Port for "tokens issued up to this moment are void" per user. Revoking a user's sessions stops refresh, but an
 * access token already issued stays valid until it expires; setting a cutoff closes that gap, so an event such as an
 * email change takes effect on the very next request. Implemented by auth-adapter-jpa and auth-adapter-mongo.
 */
public interface TokenCutoffStore {

    /** The cutoff, if one was ever set for the user. An access token whose issued-at is at or before it is void. */
    Optional<Instant> findCutoff(String userId);

    /** Sets (replaces) the user's cutoff. */
    void setCutoff(String userId, Instant cutoff);
}
