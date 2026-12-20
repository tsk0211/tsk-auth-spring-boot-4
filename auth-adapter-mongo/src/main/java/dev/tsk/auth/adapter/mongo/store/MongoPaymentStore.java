package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.payments.model.Money;
import dev.tsk.payments.model.Payment;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.model.PaymentMode;
import dev.tsk.payments.model.PaymentStatus;
import dev.tsk.payments.port.PaymentStore;
import org.bson.Document;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;
import org.springframework.data.mongodb.core.index.PartialIndexFilter;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.time.Instant;
import java.util.Date;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Payments of tsk-payments in MongoDB, collection {@value #COLLECTION}. Every change is one {@code updateFirst} whose
 * filter includes the expected status, which Mongo applies atomically per document, so two events racing for the same
 * payment can't both win.
 */
public class MongoPaymentStore implements PaymentStore {

    public static final String COLLECTION = "tsk_payments";

    private static final List<String> OPEN = PaymentStatus.OPEN.stream().map(Enum::name).toList();

    private final MongoTemplate mongo;

    public MongoPaymentStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    /** Indexes for gateway lookups, the buyer's history and the expiry job. Safe to call repeatedly. */
    public void createIndexes() {
        var ops = mongo.indexOps(COLLECTION);
        ops.createIndex(new Index().on("provider", Sort.Direction.ASC).on("providerOrderId", Sort.Direction.ASC).unique()
                .partial(PartialIndexFilter.of(Criteria.where("providerOrderId").exists(true))).named("tsk_payments_order"));
        ops.createIndex(new Index().on("provider", Sort.Direction.ASC).on("providerPaymentId", Sort.Direction.ASC)
                .sparse().named("tsk_payments_gateway"));
        ops.createIndex(new Index().on("buyerId", Sort.Direction.ASC).on("createdAt", Sort.Direction.DESC).named("tsk_payments_buyer"));
        ops.createIndex(new Index().on("status", Sort.Direction.ASC).on("expiresAt", Sort.Direction.ASC).named("tsk_payments_status"));
    }

    @Override
    public void insert(Payment p) {
        Document d = new Document("_id", p.id())
                .append("buyerId", p.buyerId()).append("itemType", p.itemType()).append("itemId", p.itemId())
                .append("quantity", p.quantity()).append("title", p.title())
                .append("currency", p.amount().currency()).append("amountMinor", p.amount().amountMinor())
                .append("flow", p.flow().name()).append("methods", p.methods().stream().map(Enum::name).sorted().toList())
                .append("provider", p.provider()).append("mode", p.mode().name())
                .append("status", p.status().name()).append("granted", p.granted())
                .append("createdAt", date(p.createdAt())).append("updatedAt", date(p.updatedAt()))
                .append("attributes", new Document(new LinkedHashMap<>(p.attributes())));
        putIfSet(d, "providerOrderId", p.providerOrderId());
        putIfSet(d, "providerPaymentId", p.providerPaymentId());
        putIfSet(d, "checkoutUrl", p.checkoutUrl());
        putIfSet(d, "qrImageUrl", p.qrImageUrl());
        putIfSet(d, "expiresAt", date(p.expiresAt()));
        putIfSet(d, "failureReason", p.failureReason());
        mongo.insert(d, COLLECTION);
    }

    @Override
    public boolean markPending(String id, String orderId, String checkoutUrl, String qrImageUrl, Instant expiresAt, Instant at) {
        Update update = new Update().set("status", PaymentStatus.PENDING.name()).set("providerOrderId", orderId)
                .set("updatedAt", date(at));
        setIfPresent(update, "checkoutUrl", checkoutUrl);
        setIfPresent(update, "qrImageUrl", qrImageUrl);
        setIfPresent(update, "expiresAt", date(expiresAt));
        return changed(Criteria.where("_id").is(id).and("status").is(PaymentStatus.CREATED.name()), update);
    }

    @Override
    public Optional<Payment> find(String id) {
        return one(Criteria.where("_id").is(id));
    }

    @Override
    public Optional<Payment> findByProviderOrder(String provider, String providerOrderId) {
        return one(Criteria.where("provider").is(provider).and("providerOrderId").is(providerOrderId));
    }

    @Override
    public Optional<Payment> findByProviderPayment(String provider, String providerPaymentId) {
        return one(Criteria.where("provider").is(provider).and("providerPaymentId").is(providerPaymentId));
    }

    @Override
    public boolean transition(String id, Set<PaymentStatus> from, PaymentStatus to, String providerPaymentId, String reason, Instant at) {
        Update update = new Update().set("status", to.name()).set("updatedAt", date(at));
        setIfPresent(update, "providerPaymentId", providerPaymentId);
        setIfPresent(update, "failureReason", clip(reason));
        return changed(Criteria.where("_id").is(id).and("status").in(from.stream().map(Enum::name).toList()), update);
    }

    @Override
    public void noteFailure(String id, String reason, Instant at) {
        changed(Criteria.where("_id").is(id).and("status").in(OPEN),
                new Update().set("failureReason", clip(reason)).set("updatedAt", date(at)));
    }

    @Override
    public void markGranted(String id, boolean granted, Instant at) {
        changed(Criteria.where("_id").is(id), new Update().set("granted", granted).set("updatedAt", date(at)));
    }

    @Override
    public List<Payment> forBuyer(String buyerId, int limit) {
        return many(Criteria.where("buyerId").is(buyerId), Sort.by(Sort.Direction.DESC, "createdAt"), limit);
    }

    @Override
    public int countOpen(String buyerId, Instant now) {
        Criteria notExpired = new Criteria().orOperator(Criteria.where("expiresAt").exists(false), Criteria.where("expiresAt").gt(date(now)));
        Query query = new Query(new Criteria().andOperator(Criteria.where("buyerId").is(buyerId), Criteria.where("status").in(OPEN), notExpired));
        return (int) mongo.count(query, COLLECTION);
    }

    @Override
    public List<Payment> findExpired(Instant now, int limit) {
        return many(Criteria.where("status").in(OPEN).and("expiresAt").lte(date(now)), Sort.by("expiresAt"), limit);
    }

    @Override
    public List<Payment> findUngranted(int limit) {
        return many(Criteria.where("status").is(PaymentStatus.PAID.name()).and("granted").is(false), Sort.by("updatedAt"), limit);
    }

    @Override
    public List<Payment> findByStatus(PaymentStatus status, int limit) {
        return many(Criteria.where("status").is(status.name()), Sort.by(Sort.Direction.DESC, "updatedAt"), limit);
    }

    private boolean changed(Criteria filter, Update update) {
        return mongo.updateFirst(new Query(filter), update, COLLECTION).getModifiedCount() > 0;
    }

    private Optional<Payment> one(Criteria criteria) {
        return Optional.ofNullable(mongo.findOne(new Query(criteria), Document.class, COLLECTION)).map(MongoPaymentStore::toPayment);
    }

    private List<Payment> many(Criteria criteria, Sort sort, int limit) {
        return mongo.find(new Query(criteria).with(sort).limit(limit), Document.class, COLLECTION).stream()
                .map(MongoPaymentStore::toPayment).toList();
    }

    static Payment toPayment(Document d) {
        Set<PaymentMethod> methods = EnumSet.noneOf(PaymentMethod.class);
        List<?> names = d.get("methods", List.class);
        if (names != null) names.forEach(n -> methods.add(PaymentMethod.valueOf(String.valueOf(n))));
        Map<String, String> attributes = new LinkedHashMap<>();
        Document attrs = d.get("attributes", Document.class);
        if (attrs != null) attrs.forEach((k, v) -> attributes.put(k, v == null ? "" : String.valueOf(v)));
        return new Payment(d.getString("_id"), d.getString("buyerId"), d.getString("itemType"), d.getString("itemId"),
                d.getInteger("quantity", 1), d.getString("title"),
                new Money(d.getString("currency"), ((Number) d.get("amountMinor")).longValue()),
                PaymentFlow.valueOf(d.getString("flow")), methods, d.getString("provider"), PaymentMode.valueOf(d.getString("mode")),
                d.getString("providerOrderId"), d.getString("providerPaymentId"), PaymentStatus.valueOf(d.getString("status")),
                d.getString("checkoutUrl"), d.getString("qrImageUrl"), instant(d.getDate("expiresAt")), instant(d.getDate("createdAt")),
                instant(d.getDate("updatedAt")), d.getString("failureReason"), d.getBoolean("granted", false), attributes);
    }

    private static void putIfSet(Document d, String key, Object value) {
        if (value != null) d.append(key, value);
    }

    private static void setIfPresent(Update update, String key, Object value) {
        if (value != null) update.set(key, value);
    }

    private static String clip(String value) {
        return value == null || value.length() <= 200 ? value : value.substring(0, 200);
    }

    private static Date date(Instant i) {
        return i == null ? null : Date.from(i);
    }

    private static Instant instant(Date d) {
        return d == null ? null : d.toInstant();
    }
}
