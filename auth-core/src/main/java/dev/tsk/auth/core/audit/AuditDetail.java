package dev.tsk.auth.core.audit;

import java.util.List;

/**
 * The "who did what to which thing" of an event, for the audit trail. Everything is optional: whatever is left out is worked
 * out from the event and the current request (the actor is the signed-in caller, the subject is the event's user).
 *
 * @param actorId     who did it (a user id, an API-key owner's id, or {@code system})
 * @param actorType   {@code USER}, {@code API_KEY} or {@code SYSTEM}
 * @param action      what was done, as a stable dotted name such as {@code workspace.rename}
 * @param subjectType what kind of thing it was done to ({@code user}, {@code workspace}, {@code project} ...)
 * @param subjectId   which one
 * @param scopeId     the workspace or project it happened in, to ask "everything that happened in this project"
 * @param changes     from what to what
 */
public record AuditDetail(String actorId, String actorType, String action, String subjectType, String subjectId,
                          String scopeId, List<AuditChange> changes) {

    public AuditDetail {
        changes = changes == null ? List.of() : List.copyOf(changes);
    }

    public static AuditDetail of(String actorId, String subjectType, String subjectId, AuditChange... changes) {
        return new AuditDetail(actorId, null, null, subjectType, subjectId, null, List.of(changes));
    }
}
