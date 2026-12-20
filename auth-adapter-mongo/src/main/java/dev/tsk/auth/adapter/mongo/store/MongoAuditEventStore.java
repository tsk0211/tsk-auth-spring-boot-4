package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoAuditEvent;
import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.AuditEventStore;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** The audit trail in a Mongo collection. Insert and read only (and the optional retention purge). */
public class MongoAuditEventStore implements AuditEventStore {

    private final MongoTemplate mongo;

    public MongoAuditEventStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public void record(AuditEntry e) {
        mongo.insert(toDocument(e));
    }

    @Override
    public void recordAll(List<AuditEntry> entries) {
        if (entries.isEmpty()) return;
        mongo.insert(entries.stream().map(MongoAuditEventStore::toDocument).toList(), MongoAuditEvent.class);
    }

    private static MongoAuditEvent toDocument(AuditEntry e) {
        return new MongoAuditEvent(e.id(), e.occurredAt().truncatedTo(ChronoUnit.MILLIS), e.type(), e.severity(), e.userId(),
                e.provider(), e.ipAddress(), e.deviceInfo(), e.success(), e.metadata() == null ? Map.of() : e.metadata(),
                e.actorId(), e.actorType(), e.action(), e.subjectType(), e.subjectId(), e.scopeId(), e.outcome(), e.requestId(),
                e.sessionId(), e.changes().stream().map(c -> new MongoAuditEvent.Change(c.field(), c.from(), c.to())).toList());
    }

    @Override
    public PageResult<AuditEntry> find(AuditQuery q) {
        Query filter = filter(q, new ArrayList<>());
        long total = mongo.count(filter, MongoAuditEvent.class);
        Query page = Query.of(filter).with(Sort.by(Sort.Direction.DESC, "occurredAt").and(Sort.by(Sort.Direction.DESC, "id")))
                .with(PageRequest.of(q.page(), q.size()));
        List<AuditEntry> items = mongo.find(page, MongoAuditEvent.class).stream().map(MongoAuditEventStore::toEntry).toList();
        return new PageResult<>(items, q.page(), q.size(), total);
    }

    @Override
    public List<AuditEntry> findAfter(AuditQuery q, Instant afterTime, String afterId, int limit) {
        List<Criteria> all = new ArrayList<>();
        if (afterTime != null && afterId != null) {
            Instant t = afterTime.truncatedTo(ChronoUnit.MILLIS);
            all.add(new Criteria().orOperator(Criteria.where("occurredAt").lt(t),
                    new Criteria().andOperator(Criteria.where("occurredAt").is(t), Criteria.where("id").lt(afterId))));
        }
        Query query = filter(q, all).with(Sort.by(Sort.Direction.DESC, "occurredAt").and(Sort.by(Sort.Direction.DESC, "id"))).limit(limit);
        return mongo.find(query, MongoAuditEvent.class).stream().map(MongoAuditEventStore::toEntry).toList();
    }

    @Override
    public long purgeRange(Instant from, Instant toExclusive) {
        return mongo.remove(new Query(new Criteria().andOperator(Criteria.where("occurredAt").gte(from.truncatedTo(ChronoUnit.MILLIS)),
                Criteria.where("occurredAt").lt(toExclusive.truncatedTo(ChronoUnit.MILLIS)))), MongoAuditEvent.class).getDeletedCount();
    }

    @Override
    public java.util.Optional<Instant> oldestOccurredAt() {
        MongoAuditEvent oldest = mongo.findOne(new Query().with(Sort.by(Sort.Direction.ASC, "occurredAt")).limit(1), MongoAuditEvent.class);
        return java.util.Optional.ofNullable(oldest).map(MongoAuditEvent::occurredAt);
    }

    private static Query filter(AuditQuery q, List<Criteria> all) {
        eq(all, "type", q.type());
        eq(all, "userId", q.userId());
        eq(all, "actorId", q.actorId());
        eq(all, "subjectType", q.subjectType());
        eq(all, "subjectId", q.subjectId());
        eq(all, "scopeId", q.scopeId());
        eq(all, "action", q.action());
        eq(all, "outcome", q.outcome());
        if (q.involving() != null && !q.involving().isBlank()) {
            all.add(new Criteria().orOperator(Criteria.where("actorId").is(q.involving()), Criteria.where("userId").is(q.involving()),
                    Criteria.where("subjectId").is(q.involving())));
        }
        if (q.from() != null) all.add(Criteria.where("occurredAt").gte(q.from().truncatedTo(ChronoUnit.MILLIS)));
        if (q.to() != null) all.add(Criteria.where("occurredAt").lt(q.to().truncatedTo(ChronoUnit.MILLIS)));
        return all.isEmpty() ? new Query() : new Query(new Criteria().andOperator(all.toArray(new Criteria[0])));
    }

    private static void eq(List<Criteria> all, String field, String value) {
        if (value != null && !value.isBlank()) all.add(Criteria.where(field).is(value));
    }

    private static AuditEntry toEntry(MongoAuditEvent d) {
        List<AuditChange> changes = d.changes() == null ? List.of()
                : d.changes().stream().map(c -> new AuditChange(c.field(), c.from(), c.to())).toList();
        return new AuditEntry(d.id(), d.occurredAt(), d.type(), d.severity(), d.userId(), d.provider(), d.ipAddress(), d.deviceInfo(),
                d.success(), d.metadata() == null ? Map.of() : d.metadata(), d.actorId(), d.actorType(), d.action(), d.subjectType(),
                d.subjectId(), d.scopeId(), d.outcome() != null ? d.outcome() : d.success() ? "SUCCESS" : "FAILED", d.requestId(),
                d.sessionId(), changes);
    }
}
