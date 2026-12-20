package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoFactor;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.model.FactorStatus;
import dev.tsk.auth.core.port.FactorStore;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.List;
import java.util.Optional;

import static org.springframework.data.mongodb.core.query.Criteria.where;

public class MongoFactorStore implements FactorStore {

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }

    /** Mongo stores dates at millisecond precision; truncate so save() returns what a read would. */
    private static Instant ms(Instant i) {
        return i == null ? null : i.truncatedTo(ChronoUnit.MILLIS);
    }

    private final MongoTemplate mongo;

    public MongoFactorStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public Factor save(Factor factor) {
        MongoFactor doc = toDocument(factor);
        if (doc.getId() == null) doc.setId(ids.generate(Factor.class));
        // createdAt is write-once; keep it across a re-save.
        MongoFactor existing = mongo.findById(doc.getId(), MongoFactor.class);
        if (existing != null && existing.getCreatedAt() != null) doc.setCreatedAt(existing.getCreatedAt());
        return toDomain(mongo.save(doc));
    }

    @Override
    public Factor create(Factor factor) {
        MongoFactor doc = toDocument(factor);
        if (doc.getId() == null) doc.setId(ids.generate(Factor.class));
        return toDomain(mongo.insert(doc));
    }

    @Override
    public Optional<Factor> findById(String id) {
        return Optional.ofNullable(mongo.findById(id, MongoFactor.class)).map(this::toDomain);
    }

    @Override
    public List<Factor> findByUserId(String userId) {
        return mongo.find(Query.query(where("userId").is(userId)).with(Sort.by("createdAt")), MongoFactor.class)
                .stream().map(this::toDomain).toList();
    }

    @Override
    public void deleteById(String id) {
        mongo.remove(Query.query(where("id").is(id)), MongoFactor.class);
    }

    @Override
    public void deleteByUserId(String userId) {
        mongo.remove(Query.query(where("userId").is(userId)), MongoFactor.class);
    }

    @Override
    public boolean advanceCounter(String id, long value, Instant usedAt) {
        // Compare-and-set in one update: only raises the counter, so one of two identical submissions wins.
        Query q = Query.query(where("id").is(id).orOperator(
                Criteria.where("counter").is(null), Criteria.where("counter").lt(value)));
        return mongo.updateFirst(q,
                new Update().set("counter", value).set("lastUsedAt", ms(usedAt)), MongoFactor.class)
                .getModifiedCount() == 1;
    }

    @Override
    public void touchLastUsedAt(String id, Instant usedAt) {
        mongo.updateFirst(Query.query(where("id").is(id)),
                Update.update("lastUsedAt", ms(usedAt)), MongoFactor.class);
    }

    private Factor toDomain(MongoFactor d) {
        Factor f = new Factor();
        f.setId(d.getId());
        f.setUserId(d.getUserId());
        f.setType(d.getType());
        f.setStatus(FactorStatus.valueOf(d.getStatus()));
        f.setLabel(d.getLabel());
        f.setData(d.getData() != null ? new HashMap<>(d.getData()) : null);
        f.setCounter(d.getCounter());
        f.setCreatedAt(d.getCreatedAt());
        f.setLastUsedAt(d.getLastUsedAt());
        return f;
    }

    private MongoFactor toDocument(Factor f) {
        MongoFactor d = new MongoFactor();
        d.setId(f.getId());
        d.setUserId(f.getUserId());
        d.setType(f.getType());
        d.setStatus(f.getStatus().name());
        d.setLabel(f.getLabel());
        d.setData(new HashMap<>(f.getData()));
        d.setCounter(f.getCounter());
        d.setCreatedAt(f.getCreatedAt() != null ? ms(f.getCreatedAt()) : ms(Instant.now()));
        d.setLastUsedAt(ms(f.getLastUsedAt()));
        return d;
    }
}
