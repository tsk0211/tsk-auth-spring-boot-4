package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.model.ApiKey;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.core.model.SubscriptionInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.OptionalInt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The cap on active API keys per user: default, subscription-plan driven, unlimited, and race-safe. */
class ApiKeyServiceLimitTest {

    private FakeApiKeyStore store;

    @BeforeEach
    void setUp() {
        store = new FakeApiKeyStore();
    }

    private static SubscriptionPort planAllowing(Integer maxApiKeys) {
        return new SubscriptionPort() {
            @Override public SubscriptionInfo getForUser(String userId) { return SubscriptionInfo.freeTier(userId); }
            @Override public boolean canCreateSession(String userId, int n) { return true; }
            @Override public OptionalInt maxApiKeys(String userId) {
                return maxApiKeys == null ? OptionalInt.empty() : OptionalInt.of(maxApiKeys);
            }
        };
    }

    @Test
    void newKeysGetAnIdBecauseTheStoresRequireOne() {
        ApiKeyService service = new ApiKeyService(store);
        ApiKey created = service.create("u1", "ci", List.of("*"), null).record();
        assertThat(created.getId()).isNotBlank();       // FakeApiKeyStore throws on a null id, like JPA does
        assertThat(store.keys).containsKey(created.getId());
    }

    @Test
    void defaultLimitIsTen() {
        ApiKeyService service = new ApiKeyService(store);
        for (int i = 0; i < 10; i++) service.create("u1", "k" + i, List.of("*"), null);

        assertThatThrownBy(() -> service.create("u1", "eleventh", List.of("*"), null))
                .isInstanceOf(ApiKeyLimitExceededException.class)
                .satisfies(e -> assertThat(((ApiKeyLimitExceededException) e).limit()).isEqualTo(10));
        assertThat(service.listForUser("u1")).hasSize(10);
        service.create("u2", "other-user-is-unaffected", List.of("*"), null);
    }

    @Test
    void revokedAndExpiredKeysDoNotCountTowardsTheLimit() {
        ApiKeyService service = new ApiKeyService(store, null, 2);
        ApiKey revoked = store.addActive("a", "u1");
        revoked.setRevoked(true);
        ApiKey expired = store.addActive("b", "u1");
        expired.setExpiresAt(Instant.now().minusSeconds(60));

        service.create("u1", "one", List.of("*"), null);
        service.create("u1", "two", List.of("*"), null);
        assertThatThrownBy(() -> service.create("u1", "three", List.of("*"), null))
                .isInstanceOf(ApiKeyLimitExceededException.class);
    }

    @Test
    void revokingAKeyFreesASlot() {
        ApiKeyService service = new ApiKeyService(store, null, 1);
        ApiKey first = service.create("u1", "first", List.of("*"), null).record();
        assertThatThrownBy(() -> service.create("u1", "second", List.of("*"), null))
                .isInstanceOf(ApiKeyLimitExceededException.class);

        service.revoke(first.getId(), "u1");
        service.create("u1", "second", List.of("*"), null);
    }

    @Test
    void theSubscriptionPlanOverridesTheDefault() {
        ApiKeyService service = new ApiKeyService(store, planAllowing(2), 10);
        assertThat(service.maxActiveKeysFor("u1")).isEqualTo(2);
        service.create("u1", "a", List.of("*"), null);
        service.create("u1", "b", List.of("*"), null);
        assertThatThrownBy(() -> service.create("u1", "c", List.of("*"), null))
                .isInstanceOf(ApiKeyLimitExceededException.class)
                .satisfies(e -> assertThat(((ApiKeyLimitExceededException) e).limit()).isEqualTo(2));
    }

    @Test
    void aPlanWithZeroMeansUnlimited() {
        ApiKeyService service = new ApiKeyService(store, planAllowing(0), 10);
        for (int i = 0; i < 25; i++) service.create("u1", "k" + i, List.of("*"), null);
        assertThat(service.listForUser("u1")).hasSize(25);
    }

    @Test
    void whenThePlanHasNoOpinionTheDefaultApplies() {
        ApiKeyService service = new ApiKeyService(store, planAllowing(null), 3);
        assertThat(service.maxActiveKeysFor("u1")).isEqualTo(3);
    }

    @Test
    void aConfiguredDefaultOfZeroMeansUnlimited() {
        ApiKeyService service = new ApiKeyService(store, null, 0);
        for (int i = 0; i < 15; i++) service.create("u1", "k" + i, List.of("*"), null);
        assertThat(service.listForUser("u1")).hasSize(15);
    }

    @Test
    void twoCreatesRacingPastTheCheckStillRespectTheLimit() {
        // Limit 1. While our key is being saved, a competing create (another request) lands its key too.
        ApiKeyService service = new ApiKeyService(store, null, 1);
        store.onSave = saved -> {
            if (!"competitor".equals(saved.getId()) && store.keys.size() == 1) store.addActive("competitor", "u1");
        };

        // Our create sees the user over the limit after saving, takes its own key back and fails...
        assertThatThrownBy(() -> service.create("u1", "ours", List.of("*"), null))
                .isInstanceOf(ApiKeyLimitExceededException.class);

        // ...leaving the user at the limit (the competitor), never above it, and our key gone.
        assertThat(service.listForUser("u1")).extracting(ApiKey::getId).containsExactly("competitor");
    }
}
