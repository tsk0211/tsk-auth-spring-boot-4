package dev.tsk.auth.audit;

import dev.tsk.auth.core.audit.AuditCaller;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.id.IdSpecs;
import dev.tsk.auth.core.port.AuthEventPublisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Set;
import java.util.function.Supplier;

/**
 * Makes sure every auth event is <b>audited</b>, whichever publisher the application uses (the no-op default, Kafka, the
 * notifications module): it turns the event into an audit entry (who, what, to which thing, from where) and hands it to the
 * {@link AsyncAuditWriter}, then passes the event on unchanged, so nothing the existing publisher did is lost.
 *
 * <p>Auditing never slows or breaks the request that raised the event: the work done here is building one object and putting
 * it on a queue; the log line and the database write happen on the writer's thread.
 *
 * <p>The collaborators are looked up on first use: this publisher is created very early, before the beans they depend on.
 */
public class AuditingAuthEventPublisher implements AuthEventPublisher {

    private static final Logger log = LoggerFactory.getLogger(AuditingAuthEventPublisher.class);

    private final AuthEventPublisher delegate;
    private final Supplier<AsyncAuditWriter> writer;
    private final Set<EventType> excluded;
    private Supplier<AuditCaller.Source> callers = () -> () -> AuditCaller.NONE;
    private Supplier<IdAssigner> ids = IdAssigner::withDefaults;
    private volatile AsyncAuditWriter resolvedWriter;
    private volatile AuditCaller.Source resolvedCallers;
    private volatile IdAssigner resolvedIds;

    public AuditingAuthEventPublisher(AuthEventPublisher delegate, Supplier<AsyncAuditWriter> writer, Set<EventType> excluded) {
        this.delegate = delegate;
        this.writer = writer;
        this.excluded = excluded;
    }

    public void setIds(Supplier<IdAssigner> ids) { this.ids = ids; }

    public void setCallers(Supplier<AuditCaller.Source> callers) { this.callers = callers; }

    @Override
    public void publish(AuthEvent event) {
        if (event != null && event.type() != null && !excluded.contains(event.type())) {
            try {
                AuditCaller caller = callers().current();
                writer().submit(AuditEntries.from(event, caller == null ? AuditCaller.NONE : caller,
                        ids().generator().generate(IdSpecs.EVENT)));
            } catch (RuntimeException e) {
                // the audit trail must never break the action that is being audited, but a gap in it must not be silent
                log.error("[tsk-auth/audit] Could not record {} event: {}", event.type(), e.toString());
            }
        }
        delegate.publish(event);
    }

    /** The publisher this one wraps. */
    public AuthEventPublisher delegate() { return delegate; }

    private AsyncAuditWriter writer() {
        AsyncAuditWriter w = resolvedWriter;
        if (w == null) resolvedWriter = w = writer.get();
        return w;
    }

    private AuditCaller.Source callers() {
        AuditCaller.Source c = resolvedCallers;
        if (c == null) resolvedCallers = c = callers.get();
        return c;
    }

    private IdAssigner ids() {
        IdAssigner i = resolvedIds;
        if (i == null) resolvedIds = i = ids.get();
        return i;
    }
}
