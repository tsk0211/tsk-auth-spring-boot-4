package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.core.model.EmailVerificationToken;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.assertj.core.api.Assertions.assertThat;

/** Email verification tokens on Mongo: found by hash, the newest open one per user, single use, and cleaned up once expired. */
class EmailVerificationStoreTest extends AbstractMongoStoreTest {

    private MongoEmailVerificationStore store;
    private final Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);

    @BeforeEach
    void setUp() {
        store = new MongoEmailVerificationStore(mongo);
    }

    private EmailVerificationToken token(String id, String userId, String purpose, Instant createdAt, Instant expiresAt) {
        EmailVerificationToken t = new EmailVerificationToken();
        t.setId(id);
        t.setUserId(userId);
        t.setEmail(userId + "@example.com");
        t.setPurpose(purpose);
        t.setTokenHash("hash-" + id);
        t.setCodeHash("code-" + id);
        t.setCreatedAt(createdAt);
        t.setExpiresAt(expiresAt);
        t.setCodeExpiresAt(expiresAt);
        return t;
    }

    @Test
    void aTokenIsFoundByItsHashWithEveryField() {
        store.create(token("EV1", "u1", EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION, now, now.plusSeconds(600)));

        EmailVerificationToken found = store.findByTokenHash("hash-EV1").orElseThrow();
        assertThat(found.getUserId()).isEqualTo("u1");
        assertThat(found.getEmail()).isEqualTo("u1@example.com");
        assertThat(found.getCodeHash()).isEqualTo("code-EV1");
        assertThat(found.getExpiresAt()).isEqualTo(now.plusSeconds(600));
        assertThat(store.findByTokenHash("nope")).isEmpty();
        assertThat(store.findByTokenHash(null)).isEmpty();
    }

    @Test
    void theNewestOpenVerificationIsTheActiveOneAndInvalidatingClosesThemAll() {
        store.save(token("EV1", "u1", EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION, now.minusSeconds(60), now.plusSeconds(600)));
        store.save(token("EV2", "u1", EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION, now, now.plusSeconds(600)));
        store.save(token("EC1", "u1", EmailVerificationToken.PURPOSE_EMAIL_CHANGE, now.plusSeconds(1), now.plusSeconds(600)));

        assertThat(store.findActiveByUserId("u1")).hasValueSatisfying(t -> assertThat(t.getId()).isEqualTo("EV2"));

        store.invalidateForUser("u1");

        assertThat(store.findActiveByUserId("u1")).isEmpty();
        assertThat(store.findByTokenHash("hash-EC1").orElseThrow().getConsumedAt()).as("an email change is left alone").isNull();
    }

    @Test
    void attemptsCountUpAndATokenIsUsedOnce() {
        store.save(token("EV1", "u1", EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION, now, now.plusSeconds(600)));
        assertThat(store.incrementAttempts("EV1")).isEqualTo(1);
        assertThat(store.incrementAttempts("EV1")).isEqualTo(2);
        assertThat(store.incrementAttempts("gone")).isEqualTo(Integer.MAX_VALUE);

        assertThat(store.markUsed("EV1")).isTrue();
        assertThat(store.markUsed("EV1")).isFalse();
        assertThat(store.findByTokenHash("hash-EV1").orElseThrow().isConsumed()).isTrue();
    }

    @Test
    void onlyTokensWhoseLinkAndCodeHaveBothExpiredAreDeleted() {
        Instant cutoff = now;
        EmailVerificationToken old = token("OLD", "u1", EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION, now.minusSeconds(900), now.minusSeconds(300));
        EmailVerificationToken liveCode = token("CODE", "u2", EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION, now.minusSeconds(900), now.minusSeconds(300));
        liveCode.setCodeExpiresAt(now.plusSeconds(300));
        EmailVerificationToken noCode = token("NOCODE", "u3", EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION, now.minusSeconds(900), now.minusSeconds(300));
        noCode.setCodeExpiresAt(null);
        store.save(old);
        store.save(liveCode);
        store.save(noCode);
        store.save(token("LIVE", "u4", EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION, now, now.plusSeconds(600)));

        assertThat(store.deleteExpiredBefore(cutoff)).isEqualTo(2);
        assertThat(store.findByTokenHash("hash-CODE")).isPresent();
        assertThat(store.findByTokenHash("hash-LIVE")).isPresent();
    }
}
