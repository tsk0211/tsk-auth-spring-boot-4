package dev.tsk.auth.audit;

import dev.tsk.auth.core.audit.AuditCaller;
import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.audit.AuditTrail;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.id.IdSpecs;
import dev.tsk.auth.core.port.AuditEventStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** The {@link AuditTrail} an application records its own actions with: builds the entry on the calling thread, queues it, returns. */
public class QueuedAuditTrail implements AuditTrail {

    /** Request attribute set once a request has recorded an entry itself; the automatic per-endpoint entry is then left out. */
    static final String RECORDED_ATTRIBUTE = "tsk.auth.audit.recorded";

    private static final Logger log = LoggerFactory.getLogger(QueuedAuditTrail.class);
    private static final int MAX_VALUE = 1000;

    private final AsyncAuditWriter writer;
    private final AuditCaller.Source callers;
    private IdAssigner ids = IdAssigner.withDefaults();

    public QueuedAuditTrail(AsyncAuditWriter writer, AuditCaller.Source callers) {
        this.writer = writer;
        this.callers = callers;
    }

    public void setIds(IdAssigner ids) { this.ids = ids; }

    @Override
    public Entry record(String action) {
        return new Builder(action);
    }

    private final class Builder implements Entry {
        private final String action;
        private String subjectType;
        private String subjectId;
        private String scopeId;
        private String outcome = "SUCCESS";
        private String actorId;
        private String actorType;
        private final List<AuditChange> changes = new ArrayList<>();
        private final Map<String, String> meta = new LinkedHashMap<>();
        private final Instant at = Instant.now();

        Builder(String action) { this.action = action; }

        @Override public Entry subject(String type, String id) { this.subjectType = type; this.subjectId = id; return this; }
        @Override public Entry scope(String scopeId) { this.scopeId = scopeId; return this; }
        @Override public Entry change(String field, Object from, Object to) {
            changes.add(new AuditChange(field, text(from), text(to)));
            return this;
        }
        @Override public Entry meta(String key, String value) { if (key != null && value != null) meta.put(key, cut(value)); return this; }
        @Override public Entry outcome(String outcome) {
            this.outcome = outcome == null ? "SUCCESS" : outcome.trim().toUpperCase(Locale.ROOT);
            return this;
        }
        @Override public Entry actor(String actorId, String actorType) { this.actorId = actorId; this.actorType = actorType; return this; }

        @Override
        public void commit() {
            try {
                AuditCaller caller = callers.current();
                if (caller == null) caller = AuditCaller.NONE;
                boolean ok = "SUCCESS".equals(outcome);
                String who = actorId != null ? actorId : caller.actorId();
                String whoType = actorId != null ? (actorType != null ? actorType : "USER")
                        : caller.actorId() != null ? caller.actorType() : "SYSTEM";
                writer.submit(new AuditEventStore.AuditEntry(ids.generator().generate(IdSpecs.EVENT), at,
                        AuditEventStore.ACTION_TYPE, ok ? "INFO" : "WARN", who, null, caller.ipAddress(), caller.userAgent(), ok,
                        meta, who, whoType, action, subjectType, subjectId, scopeId, outcome, caller.requestId(),
                        caller.sessionId(), changes));
                RequestAttributes request = RequestContextHolder.getRequestAttributes();
                if (request != null) request.setAttribute(RECORDED_ATTRIBUTE, Boolean.TRUE, RequestAttributes.SCOPE_REQUEST);
            } catch (RuntimeException e) {
                log.error("[tsk-auth/audit] Could not record action {}: {}", action, e.toString());
            }
        }
    }

    private static String text(Object value) {
        return value == null ? null : cut(String.valueOf(value));
    }

    private static String cut(String value) {
        return value.length() <= MAX_VALUE ? value : value.substring(0, MAX_VALUE);
    }
}
