package dev.tsk.auth.core.port;

import dev.tsk.auth.core.id.IdFormat;
import dev.tsk.auth.core.id.IdSpec;

import java.time.Instant;
import java.util.Optional;

/**
 * Port for creating every id the library assigns (users, sessions, keys, events, ...).
 *
 * The kind of id is chosen by an {@link IdSpec} (prefix, letter case, random length), normally read
 * from a {@code @GeneratedId} annotation by {@code IdAssigner}. Default implementation:
 * {@code TskIdGenerator}. An application that supplies its own bean replaces the format of
 * every id; if it changes the format it should also override {@link #isValid} and {@link #createdAt}.
 *
 * Implementations must be thread-safe and must not repeat an id: uniqueness has to come from
 * enough randomness, not from a clock or a counter shared between instances.
 */
@FunctionalInterface
public interface IdGenerator {

    String generate(IdSpec spec);

    default String generate(String prefix) {
        return generate(IdSpec.of(prefix));
    }

    /** Whether {@code id} has the shape this generator produces for {@code spec}. */
    default boolean isValid(IdSpec spec, String id) {
        return IdFormat.matches(spec, id);
    }

    /** When the id was generated, if this generator embeds that; empty otherwise. */
    default Optional<Instant> createdAt(IdSpec spec, String id) {
        return Optional.empty();
    }
}
