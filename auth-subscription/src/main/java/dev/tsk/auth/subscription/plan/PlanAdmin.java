package dev.tsk.auth.subscription.plan;

import dev.tsk.auth.core.model.PlanRecord;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.PlanVersion;

import java.util.List;

/**
 * Managing plans while the application runs. Throws {@link java.util.NoSuchElementException} for an unknown plan,
 * {@link IllegalArgumentException} for a bad request and {@link IllegalStateException} for a conflict.
 */
public interface PlanAdmin {

    List<PlanRecord> list();

    PlanRecord get(String code);

    /** Newest first. */
    List<PlanVersion> versions(String code);

    PlanVersion create(PlanRequest request, String actor);

    /** Adds a version with new limits or prices and makes it current. Existing subscribers follow the plan change policy. */
    PlanVersion addVersion(String code, PlanRequest request, String actor);

    PlanRecord setStatus(String code, PlanStatus status, String actor);
}
