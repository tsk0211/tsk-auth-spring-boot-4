package dev.tsk.auth.core.model;

import java.time.Instant;

/** A subscription plan as admins manage it: its code, status and which of its versions is current. */
public record PlanRecord(String code, PlanStatus status, int currentVersion, Instant updatedAt) {

    public PlanRecord withStatus(PlanStatus s, Instant at) {
        return new PlanRecord(code, s, currentVersion, at);
    }

    public PlanRecord withCurrentVersion(int v, Instant at) {
        return new PlanRecord(code, status, v, at);
    }
}
