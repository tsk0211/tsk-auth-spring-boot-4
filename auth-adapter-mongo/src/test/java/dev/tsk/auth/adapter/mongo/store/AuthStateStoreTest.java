package dev.tsk.auth.adapter.mongo.store;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.mongodb.client.model.IndexModel;
import dev.tsk.auth.adapter.mongo.entity.MongoAuthState;
import dev.tsk.auth.core.model.AuthState;
import org.bson.Document;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.*;

class AuthStateStoreTest extends AbstractMongoStoreTest {

    private MongoAuthStateStore store;

    @BeforeEach
    void setUp() {
        // Mirrors Spring Boot's auto-configured ObjectMapper (what a real app injects): AuthState has a
        // derived isExpired() getter that serializes as "expired", which Boot's mapper tolerates on read.
        ObjectMapper om = new ObjectMapper().findAndRegisterModules()
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
                .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        store = new MongoAuthStateStore(mongo, om);
    }

    private AuthState state(String id) {
        AuthState s = new AuthState();
        s.setId(id);
        s.setUserId("u1");
        s.setStep(AuthState.Step.MFA_PENDING);
        s.setPrimaryVerified(true);
        s.setExpiresAt(Instant.now().plusSeconds(600));
        s.putMeta("otp.hash", "abc");
        return s;
    }

    @Test
    void putGetDeleteRoundTrip() {
        store.put("k1", state("k1"), Duration.ofMinutes(10));

        AuthState read = store.get("k1").orElseThrow();
        assertEquals("u1", read.getUserId());
        assertEquals(AuthState.Step.MFA_PENDING, read.getStep());
        assertTrue(read.isPrimaryVerified());
        assertEquals("abc", read.getMeta("otp.hash")); // dotted metadata keys must survive

        store.delete("k1");
        assertTrue(store.get("k1").isEmpty());
        assertTrue(store.get("never-existed").isEmpty());
    }

    @Test
    void putReplacesAnExistingKey() {
        store.put("k1", state("first"), Duration.ofMinutes(10));
        store.put("k1", state("second"), Duration.ofMinutes(10));

        assertEquals("second", store.get("k1").orElseThrow().getId());
        assertEquals(1, mongo.count(new Query(), MongoAuthState.class));
    }

    @Test
    void expiredStateIsNotReturnedEvenBeforeTheTtlMonitorPurgesIt() {
        store.put("k1", state("k1"), Duration.ofMillis(-1));
        assertTrue(store.get("k1").isEmpty());
    }

    @Test
    void ttlIndexIsCreatedOnExpiresAt() {
        var indexes = new ArrayList<Document>();
        mongo.getCollection("auth_state").listIndexes().into(indexes);
        Document ttl = indexes.stream().filter(d -> "ttl_auth_state".equals(d.getString("name"))).findFirst().orElseThrow();
        assertEquals(0L, ((Number) ttl.get("expireAfterSeconds")).longValue());
    }

    @Test
    void removeExpiredDeletesOnlyExpiredState() {
        store.put("old", state("old"), Duration.ofSeconds(-5));
        store.put("new", state("new"), Duration.ofMinutes(5));
        assertTrue(store.removeExpired() >= 1);
        assertNull(mongo.findById("old", MongoAuthState.class));
        assertTrue(store.get("new").isPresent());
    }

    @Test
    void aStoreWithoutTtlSupportRemovesExpiredStateAsItWrites() {
        ObjectMapper om = new ObjectMapper().findAndRegisterModules()
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
                .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        MongoAuthStateStore selfCleaning = new MongoAuthStateStore(mongo, om, true);
        selfCleaning.put("stale", state("stale"), Duration.ofSeconds(-5));
        for (int n = 1; n < MongoAuthStateStore.PURGE_EVERY; n++) {
            selfCleaning.put("k" + (n % 3), state("k"), Duration.ofMinutes(5));
        }
        assertNull(mongo.findById("stale", MongoAuthState.class));
    }
}
