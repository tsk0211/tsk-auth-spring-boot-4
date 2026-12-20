package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.core.model.BillingInterval;
import dev.tsk.auth.core.model.PlanPrice;
import dev.tsk.auth.core.model.PlanRecord;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.core.model.SubscriptionPlan;
import dev.tsk.auth.core.port.PlanStore;
import org.bson.Document;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Optional;

/**
 * {@link PlanStore} in the {@code tsk_auth_plans} and {@code tsk_auth_plan_versions} collections. Without a transaction,
 * a new version is inserted first and made current second; if another admin moved the plan on in between, the version
 * is removed again and {@code false} is returned.
 */
public class MongoPlanStore implements PlanStore {

    static final String PLANS = "tsk_auth_plans";
    static final String VERSIONS = "tsk_auth_plan_versions";

    private final MongoTemplate mongo;

    public MongoPlanStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    public void createIndexes() {
        mongo.indexOps(VERSIONS).createIndex(new Index().on("code", Sort.Direction.ASC).on("version", Sort.Direction.DESC)
                .named("tsk_auth_plan_versions_code"));
    }

    @Override
    public List<PlanRecord> list() {
        return mongo.find(new Query().with(Sort.by("_id")), Document.class, PLANS).stream().map(MongoPlanStore::plan).toList();
    }

    @Override
    public Optional<PlanRecord> find(String code) {
        return Optional.ofNullable(mongo.findById(code, Document.class, PLANS)).map(MongoPlanStore::plan);
    }

    @Override
    public boolean create(PlanRecord p, PlanVersion first) {
        try {
            mongo.insert(new Document("_id", p.code()).append("status", p.status().name()).append("currentVersion", first.version())
                    .append("updatedAt", Date.from(p.updatedAt())), PLANS);
        } catch (DuplicateKeyException e) {
            return false;
        }
        try {
            mongo.insert(version(first), VERSIONS);
            return true;
        } catch (RuntimeException e) {
            mongo.remove(Query.query(Criteria.where("_id").is(p.code())), PLANS);
            throw e;
        }
    }

    @Override
    public boolean addVersion(PlanVersion next, int expectedCurrent) {
        try {
            mongo.insert(version(next), VERSIONS);
        } catch (DuplicateKeyException e) {
            return false;
        }
        long moved = mongo.updateFirst(Query.query(Criteria.where("_id").is(next.code()).and("currentVersion").is(expectedCurrent)),
                new Update().set("currentVersion", next.version()).set("updatedAt", Date.from(next.createdAt())), PLANS).getModifiedCount();
        if (moved == 0) mongo.remove(Query.query(Criteria.where("_id").is(id(next.code(), next.version()))), VERSIONS);
        return moved > 0;
    }

    @Override
    public boolean setStatus(String code, PlanStatus status) {
        return mongo.updateFirst(Query.query(Criteria.where("_id").is(code)),
                new Update().set("status", status.name()).set("updatedAt", new Date()), PLANS).getMatchedCount() > 0;
    }

    @Override
    public Optional<PlanVersion> findVersion(String code, int version) {
        return Optional.ofNullable(mongo.findById(id(code, version), Document.class, VERSIONS)).map(MongoPlanStore::version);
    }

    @Override
    public List<PlanVersion> versions(String code) {
        return mongo.find(Query.query(Criteria.where("code").is(code)).with(Sort.by(Sort.Direction.DESC, "version")), Document.class,
                VERSIONS).stream().map(MongoPlanStore::version).toList();
    }

    private static String id(String code, int version) {
        return code + "#" + version;
    }

    private static PlanRecord plan(Document d) {
        return new PlanRecord(d.getString("_id"), PlanStatus.valueOf(d.getString("status")), d.getInteger("currentVersion"),
                d.getDate("updatedAt").toInstant());
    }

    private static Document version(PlanVersion v) {
        SubscriptionPlan l = v.limits();
        Document limits = new Document("id", l.getId()).append("name", l.getName()).append("tier", l.getTier())
                .append("maxUsers", l.getMaxUsers()).append("maxSessions", l.getMaxSessions()).append("maxApiKeys", l.getMaxApiKeys())
                .append("features", l.getFeatures()).append("rateLimitRpm", l.getRateLimitRpm()).append("storageMb", l.getStorageMb())
                .append("support", l.getSupport()).append("quotas", new Document(new java.util.LinkedHashMap<>(l.getQuotas())))
                .append("trialDays", l.getTrialDays());
        List<Document> prices = new ArrayList<>();
        for (PlanPrice p : v.prices()) {
            prices.add(new Document("currency", p.currency()).append("amountMinor", p.amountMinor())
                    .append("interval", p.interval().name()).append("intervalCount", p.intervalCount())
                    .append("providerPlanIds", new Document(new java.util.LinkedHashMap<>(p.providerPlanIds()))));
        }
        return new Document("_id", id(v.code(), v.version())).append("code", v.code()).append("version", v.version())
                .append("limits", limits).append("prices", prices).append("createdBy", v.createdBy())
                .append("createdAt", Date.from(v.createdAt()));
    }

    private static PlanVersion version(Document d) {
        Document l = d.get("limits", Document.class);
        SubscriptionPlan p = new SubscriptionPlan();
        p.setId(l.getString("id"));
        p.setName(l.getString("name"));
        p.setTier(l.getString("tier"));
        p.setMaxUsers(num(l, "maxUsers").intValue());
        p.setMaxSessions(num(l, "maxSessions").intValue());
        p.setMaxApiKeys(num(l, "maxApiKeys").intValue());
        p.setFeatures(l.getList("features", String.class));
        p.setRateLimitRpm(num(l, "rateLimitRpm").intValue());
        p.setStorageMb(num(l, "storageMb").longValue());
        p.setSupport(l.getString("support"));
        p.setQuotas(quotas(l.get("quotas", Document.class)));
        p.setTrialDays(num(l, "trialDays").intValue());
        List<PlanPrice> prices = new ArrayList<>();
        for (Document pr : d.getList("prices", Document.class, List.of())) {
            prices.add(new PlanPrice(pr.getString("currency"), num(pr, "amountMinor").longValue(),
                    BillingInterval.valueOf(pr.getString("interval")), num(pr, "intervalCount").intValue(),
                    strings(pr.get("providerPlanIds", Document.class))));
        }
        return new PlanVersion(d.getString("code"), num(d, "version").intValue(), p, prices, d.getString("createdBy"),
                d.getDate("createdAt").toInstant());
    }

    private static java.util.Map<String, Long> quotas(Document d) {
        java.util.Map<String, Long> out = new java.util.LinkedHashMap<>();
        if (d != null) d.forEach((k, v) -> out.put(k, v instanceof Number n ? n.longValue() : 0L));
        return out;
    }

    private static java.util.Map<String, String> strings(Document d) {
        java.util.Map<String, String> out = new java.util.LinkedHashMap<>();
        if (d != null) d.forEach((k, v) -> { if (v != null) out.put(k, v.toString()); });
        return out;
    }

    private static Number num(Document d, String key) {
        Object v = d.get(key);
        return v instanceof Number n ? n : 0;
    }
}
