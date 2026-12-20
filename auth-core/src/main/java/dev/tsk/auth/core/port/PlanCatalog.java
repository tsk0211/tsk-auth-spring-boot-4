package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.PlanRecord;
import dev.tsk.auth.core.model.PlanVersion;

import java.util.List;
import java.util.Optional;

/** Reading plans: what login checks and payments use. Implementations may cache. */
public interface PlanCatalog {

    List<PlanRecord> plans();

    Optional<PlanRecord> plan(String code);

    /** The plan's current version, whatever its status. */
    Optional<PlanVersion> current(String code);

    Optional<PlanVersion> version(String code, int version);

    /** Forgets anything cached, so the next read sees the latest admin change. Default: nothing is cached. */
    default void refresh() { }
}
