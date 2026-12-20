package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.Factor;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/** Persistence of enrolled second factors. See {@link Factor}. */
public interface FactorStore {

    Factor save(Factor factor);

    /** Inserts a new factor; fails rather than overwrite an existing id. Defaults to {@link #save}. */
    default Factor create(Factor factor) {
        return save(factor);
    }

    Optional<Factor> findById(String id);

    /** Every factor of the user, pending and active, oldest first. */
    List<Factor> findByUserId(String userId);

    /** Only the ACTIVE factors: what login offers. */
    default List<Factor> findActiveByUserId(String userId) {
        return findByUserId(userId).stream().filter(Factor::isActive).toList();
    }

    void deleteById(String id);

    /** Removes every factor of the user (account deletion). */
    void deleteByUserId(String userId);

    /**
     * Raises {@code counter} to {@code value} only if it is currently null or lower, as one atomic
     * update: of two parallel requests presenting the same TOTP step or signature counter, exactly
     * one gets {@code true}. Also stamps {@code lastUsedAt}.
     */
    boolean advanceCounter(String id, long value, Instant usedAt);

    /** Stamps {@code lastUsedAt} only (factors without a counter, such as email codes). */
    void touchLastUsedAt(String id, Instant usedAt);
}
