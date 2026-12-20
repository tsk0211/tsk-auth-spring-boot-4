package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.payments.model.Money;
import dev.tsk.payments.model.Payment;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.model.PaymentMode;
import dev.tsk.payments.model.PaymentStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.mongodb.test.autoconfigure.DataMongoTest;
import org.springframework.data.mongodb.core.MongoTemplate;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The payment stores on MongoDB (embedded, or {@code TSK_TEST_MONGO_URI} in CI), with the indexes the
 * adapter creates in production. Boots from {@link AbstractMongoStoreTest}'s configuration.
 */
@org.junit.jupiter.api.extension.ExtendWith(dev.tsk.auth.adapter.mongo.MongoTestEnvironment.class)
@DataMongoTest
class MongoPaymentStoreTest {

    private static final Instant NOW = Instant.parse("2026-12-17T10:00:00Z");

    @Autowired MongoTemplate mongo;

    private MongoPaymentStore store;
    private MongoPaymentWebhookEventStore webhooks;
    private MongoPaymentSettingStore settings;

    @BeforeEach
    void setUp() {
        mongo.dropCollection(MongoPaymentStore.COLLECTION);
        mongo.dropCollection(MongoPaymentWebhookEventStore.COLLECTION);
        mongo.dropCollection(MongoPaymentSettingStore.COLLECTION);
        store = new MongoPaymentStore(mongo);
        store.createIndexes();
        webhooks = new MongoPaymentWebhookEventStore(mongo);
        settings = new MongoPaymentSettingStore(mongo, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static Payment created(String id, String buyer, Instant expiresAt) {
        return new Payment(id, buyer, "plan", "pro", 1, "Pro", new Money("INR", 50000), PaymentFlow.QR,
                EnumSet.of(PaymentMethod.UPI, PaymentMethod.CARD), "razorpay", PaymentMode.TEST, null, null, PaymentStatus.CREATED,
                null, null, expiresAt, NOW, NOW, null, false, Map.of("planVersion", "2", "note", "a=b&c"));
    }

    @Test
    void roundTripKeepsEveryField() {
        store.insert(created("p1", "u1", NOW.plusSeconds(600)));
        assertThat(store.markPending("p1", "qr_1", null, "https://rzp.io/qr.png", NOW.plusSeconds(600), NOW)).isTrue();

        Payment p = store.findByProviderOrder("razorpay", "qr_1").orElseThrow();
        assertThat(p.id()).isEqualTo("p1");
        assertThat(p.status()).isEqualTo(PaymentStatus.PENDING);
        assertThat(p.amount()).isEqualTo(new Money("INR", 50000));
        assertThat(p.methods()).containsExactlyInAnyOrder(PaymentMethod.UPI, PaymentMethod.CARD);
        assertThat(p.attributes()).containsEntry("planVersion", "2").containsEntry("note", "a=b&c");
        assertThat(store.findByProviderOrder("stripe", "qr_1")).isEmpty();
    }

    @Test
    void transitionsOnlyFromTheExpectedStates() {
        store.insert(created("p1", "u1", NOW.plusSeconds(600)));
        store.markPending("p1", "qr_1", null, null, NOW.plusSeconds(600), NOW);

        assertThat(store.transition("p1", Set.of(PaymentStatus.CREATED), PaymentStatus.PAID, "pay_1", null, NOW)).isFalse();
        assertThat(store.transition("p1", PaymentStatus.OPEN, PaymentStatus.PAID, "pay_1", null, NOW)).isTrue();
        assertThat(store.transition("p1", PaymentStatus.OPEN, PaymentStatus.EXPIRED, null, "late", NOW)).isFalse();

        assertThat(store.findByProviderPayment("razorpay", "pay_1")).get().extracting(Payment::status).isEqualTo(PaymentStatus.PAID);
        assertThat(store.findUngranted(10)).extracting(Payment::id).containsExactly("p1");
        store.markGranted("p1", true, NOW);
        assertThat(store.findUngranted(10)).isEmpty();
    }

    @Test
    void aGatewayOrderBelongsToOnePayment() {
        store.insert(created("p1", "u1", NOW.plusSeconds(600)));
        store.insert(created("p2", "u1", NOW.plusSeconds(600)));
        store.markPending("p1", "qr_1", null, null, NOW.plusSeconds(600), NOW);
        assertThatThrownBy(() -> store.markPending("p2", "qr_1", null, null, NOW.plusSeconds(600), NOW))
                .isInstanceOf(RuntimeException.class);
    }

    @Test
    void openAndExpiredQueries() {
        store.insert(created("live", "u1", NOW.plusSeconds(600)));
        store.insert(created("old", "u1", NOW.minusSeconds(1)));
        store.insert(created("other", "u2", NOW.plusSeconds(600)));

        assertThat(store.countOpen("u1", NOW)).isEqualTo(1);
        assertThat(store.findExpired(NOW, 10)).extracting(Payment::id).containsExactly("old");
        assertThat(store.forBuyer("u1", 10)).hasSize(2);
    }

    @Test
    void webhookEventIsClaimedOnceUntilItFails() {
        Duration stale = Duration.ofMinutes(2);
        assertThat(webhooks.claim("razorpay", "evt_1", NOW, stale)).isTrue();
        assertThat(webhooks.claim("razorpay", "evt_1", NOW, stale)).isFalse();
        assertThat(webhooks.claim("stripe", "evt_1", NOW, stale)).isTrue();

        webhooks.markFailed("razorpay", "evt_1", "boom", NOW);
        assertThat(webhooks.claim("razorpay", "evt_1", NOW, stale)).isTrue();
        webhooks.markProcessed("razorpay", "evt_1", NOW);
        assertThat(webhooks.claim("razorpay", "evt_1", NOW.plus(Duration.ofHours(1)), stale)).isFalse();
    }

    @Test
    void aStuckClaimCanBeRetakenAfterTheTimeout() {
        Duration stale = Duration.ofMinutes(2);
        assertThat(webhooks.claim("razorpay", "evt_2", NOW, stale)).isTrue();
        assertThat(webhooks.claim("razorpay", "evt_2", NOW.plus(Duration.ofMinutes(3)), stale)).isTrue();
    }

    @Test
    void settingsAreStoredAndReplaced() {
        assertThat(settings.get("enabled")).isEmpty();
        settings.put("enabled", "true", "admin");
        settings.put("enabled", "false", "admin");
        assertThat(settings.get("enabled")).contains("false");
    }
}
