package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.PlanRecord;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.PlanVersion;

import java.util.List;
import java.util.Optional;

/**
 * Where subscription plans and their versions are kept. auth-subscription brings a JDBC implementation and the Mongo
 * adapter a Mongo one; register your own bean to keep them elsewhere. Versions are never changed once added.
 */
public interface PlanStore {

    List<PlanRecord> list();

    Optional<PlanRecord> find(String code);

    /** Adds a new plan with its first version. {@code false} when the code is taken. */
    boolean create(PlanRecord plan, PlanVersion first);

    /** Adds {@code next} and makes it current, only if the plan's current version is still {@code expectedCurrent}. */
    boolean addVersion(PlanVersion next, int expectedCurrent);

    /** {@code false} when there is no such plan. */
    boolean setStatus(String code, PlanStatus status);

    Optional<PlanVersion> findVersion(String code, int version);

    /** Every version of the plan, newest first. */
    List<PlanVersion> versions(String code);
}
