package dev.tsk.auth.provider.webauthn;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.model.FactorStatus;
import dev.tsk.auth.core.port.FactorStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Whole ceremonies against the real Yubico verifier, with a software authenticator standing in for the
 * browser and the key: registration, login assertions, replay, wrong origin, forged signatures, several keys.
 */
class WebAuthnMfaProviderTest {

    private static final String ORIGIN = "https://app.example.com";

    private Store store;
    private MutableClock clock;
    private WebAuthnProperties props;
    private WebAuthnMfaProvider provider;
    private BaseUser user;
    private int next;

    @BeforeEach
    void setUp() {
        store = new Store();
        clock = new MutableClock(Instant.parse("2026-03-01T09:00:00Z"));
        props = new WebAuthnProperties();
        props.setEnabled(true);
        props.setRpId("example.com");
        props.setRpName("Example");
        props.setOrigins(Set.of(ORIGIN));
        provider = new WebAuthnMfaProvider(store, props, clock);
        user = new BaseUser();
        user.setId("US-1");
        user.setEmail("alice@example.com");
        user.setName("Alice");
    }

    /** Registers {@code key} as a new active factor and returns its id. */
    private String enroll(SoftwareAuthenticator key) {
        Factor f = new Factor();
        f.setId("FA" + (++next));
        f.setUserId(user.getId());
        f.setType("WEBAUTHN");
        f.setStatus(FactorStatus.PENDING);
        Map<String, Object> setup = provider.beginEnrollment(user, f, Map.of());
        store.save(f);
        // As the factor service does: confirm on the loaded factor, then activate and save it.
        Factor loaded = store.get(f.getId());
        assertThat(provider.confirmEnrollment(user, loaded, key.create(setup))).isTrue();
        loaded.setStatus(FactorStatus.ACTIVE);
        store.save(loaded);
        return f.getId();
    }

    /** Asks for a login challenge on the first active key and returns the options the browser would get. */
    private Map<String, Object> challenge(String stateId) {
        Factor any = store.byId.values().stream().filter(Factor::isActive).findFirst().orElseThrow();
        return provider.issueChallenge(user, store.get(any.getId()), stateId);
    }

    private boolean verify(String factorId, String assertion, String stateId) {
        return provider.verify(user, store.get(factorId), assertion, stateId);
    }

    // ── enrolment ──────────────────────────────────────────────────────────────

    @Test
    void beginEnrollmentGivesTheBrowserCreationOptionsForThisSiteAndUser() {
        Factor f = new Factor();
        f.setId("FA1");

        Map<String, Object> setup = provider.beginEnrollment(user, f, Map.of());

        @SuppressWarnings("unchecked") Map<String, Object> pk = (Map<String, Object>) setup.get("publicKey");
        assertThat(pk.get("challenge")).asString().isNotBlank();
        assertThat(((Map<?, ?>) pk.get("rp")).get("id")).isEqualTo("example.com");
        assertThat(((Map<?, ?>) pk.get("user")).get("name")).isEqualTo("alice@example.com");
        assertThat(f.data("registrationRequest")).isNotBlank();
        assertThat(f.getLabel()).isEqualTo("Security key");
    }

    @Test
    void aValidAttestationStoresTheCredentialAndDropsTheRequest() {
        SoftwareAuthenticator key = new SoftwareAuthenticator(ORIGIN);
        String id = enroll(key);

        Factor f = store.get(id);
        assertThat(f.data("credentialId")).isEqualTo(key.credentialIdBase64Url());
        assertThat(f.data("publicKey")).isNotBlank();
        assertThat(f.data("registrationRequest")).isNull();
        assertThat(f.getCounter()).isZero();
    }

    @Test
    void anAttestationFromAWrongOriginOrForAnotherChallengeIsRejected() {
        Factor f = new Factor();
        f.setId("FA1");
        f.setUserId(user.getId());
        Map<String, Object> setup = provider.beginEnrollment(user, f, Map.of());

        SoftwareAuthenticator phisher = new SoftwareAuthenticator(ORIGIN);
        phisher.originOverride = "https://evil.example.net";
        assertThat(provider.confirmEnrollment(user, f, phisher.create(setup))).isFalse();

        Factor other = new Factor();
        other.setId("FA2");
        other.setUserId(user.getId());
        provider.beginEnrollment(user, other, Map.of());          // a different challenge
        assertThat(provider.confirmEnrollment(user, other, new SoftwareAuthenticator(ORIGIN).create(setup))).isFalse();
    }

    @Test
    void garbageAndMissingProofAreRejected() {
        Factor f = new Factor();
        f.setId("FA1");
        provider.beginEnrollment(user, f, Map.of());
        assertThat(provider.confirmEnrollment(user, f, "not json")).isFalse();
        assertThat(provider.confirmEnrollment(user, f, null)).isFalse();
        assertThat(provider.confirmEnrollment(user, new Factor(), "{}")).isFalse();
    }

    // ── login ──────────────────────────────────────────────────────────────────

    @Test
    void aSignedAssertionForTheLoginChallengeLogsInOnceAndTheCounterAdvances() {
        SoftwareAuthenticator key = new SoftwareAuthenticator(ORIGIN);
        String id = enroll(key);

        Map<String, Object> options = challenge("s1");
        @SuppressWarnings("unchecked") Map<String, Object> pk = (Map<String, Object>) options.get("publicKey");
        assertThat(pk.get("allowCredentials").toString()).contains(key.credentialIdBase64Url());

        String assertion = key.get(options);
        assertThat(verify(id, assertion, "s1")).isTrue();
        assertThat(store.get(id).getCounter()).isEqualTo(1L);
        assertThat(verify(id, assertion, "s1")).as("the challenge is spent").isFalse();

        assertThat(verify(id, key.get(challenge("s2")), "s2")).isTrue();
        assertThat(store.get(id).getCounter()).isEqualTo(2L);
    }

    @Test
    void anAssertionOnlyWorksForTheLoginOrStepUpThatAskedForIt() {
        SoftwareAuthenticator key = new SoftwareAuthenticator(ORIGIN);
        String id = enroll(key);
        Map<String, Object> options = challenge("s1");
        String assertion = key.get(options);

        assertThat(verify(id, assertion, "s2")).isFalse();
        assertThat(verify(id, assertion, null)).isFalse();
    }

    @Test
    void aWrongOriginAForgedSignatureAndGarbageAreRejected() {
        SoftwareAuthenticator key = new SoftwareAuthenticator(ORIGIN);
        String id = enroll(key);

        Map<String, Object> options = challenge("s1");
        assertThat(verify(id, SoftwareAuthenticator.tamper(key.get(options)), "s1")).isFalse();

        options = challenge("s1");
        key.originOverride = "https://evil.example.net";
        assertThat(verify(id, key.get(options), "s1")).isFalse();
        key.originOverride = null;

        options = challenge("s1");
        assertThat(verify(id, "{ nope", "s1")).isFalse();
        assertThat(verify(id, "", "s1")).isFalse();
        assertThat(verify(id, null, "s1")).isFalse();
        assertThat(store.get(id).getCounter()).as("nothing advanced").isZero();
    }

    @Test
    void aFailedAttemptSpendsTheChallenge() {
        SoftwareAuthenticator key = new SoftwareAuthenticator(ORIGIN);
        String id = enroll(key);
        Map<String, Object> options = challenge("s1");

        assertThat(verify(id, SoftwareAuthenticator.tamper(key.get(options)), "s1")).isFalse();
        assertThat(verify(id, key.get(options), "s1")).as("must ask again").isFalse();
        assertThat(verify(id, key.get(challenge("s1")), "s1")).isTrue();
    }

    @Test
    void anExpiredChallengeIsRejected() {
        SoftwareAuthenticator key = new SoftwareAuthenticator(ORIGIN);
        String id = enroll(key);
        String assertion = key.get(challenge("s1"));

        clock.advance(Duration.ofMinutes(props.getChallengeExpiryMinutes()).plusSeconds(1));

        assertThat(verify(id, assertion, "s1")).isFalse();
    }

    @Test
    void aCounterThatDoesNotRiseIsRejectedAsACloneSign() {
        SoftwareAuthenticator key = new SoftwareAuthenticator(ORIGIN);
        String id = enroll(key);
        assertThat(verify(id, key.get(challenge("s1")), "s1")).isTrue();
        assertThat(verify(id, key.get(challenge("s2")), "s2")).isTrue();

        key.signatureCount = 0;                                   // a copy of the key, behind the real one
        assertThat(verify(id, key.get(challenge("s3")), "s3")).isFalse();
    }

    @Test
    void aKeyThatAlwaysReportsZeroIsAccepted() {
        SoftwareAuthenticator key = new SoftwareAuthenticator(ORIGIN);
        String id = enroll(key);
        Map<String, Object> options = challenge("s1");
        key.signatureCount = -1;                                  // get() adds one: the key reports 0, as many do
        assertThat(verify(id, key.get(options), "s1")).isTrue();
        assertThat(store.get(id).getLastUsedAt()).isNotNull();
    }

    @Test
    void withTwoKeysEitherCanAnswerButEachOnlyForItself() {
        SoftwareAuthenticator a = new SoftwareAuthenticator(ORIGIN);
        SoftwareAuthenticator b = new SoftwareAuthenticator(ORIGIN);
        String idA = enroll(a);
        String idB = enroll(b);

        Map<String, Object> options = challenge("s1");
        String byB = b.get(options);
        assertThat(verify(idA, byB, "s1")).as("A's factor ignores B's assertion").isFalse();
        assertThat(verify(idB, byB, "s1")).isTrue();
        assertThat(store.get(idA).getCounter()).isZero();
        assertThat(store.get(idB).getCounter()).isEqualTo(1L);
    }

    @Test
    void noActiveKeyMeansNoChallenge() {
        Factor f = new Factor();
        f.setId("FA1");
        f.setType("WEBAUTHN");
        f.setUserId(user.getId());
        assertThat(provider.issueChallenge(user, f, "s1")).isEmpty();
    }

    @Test
    void aPendingKeyCannotLogIn() {
        SoftwareAuthenticator key = new SoftwareAuthenticator(ORIGIN);
        Factor f = new Factor();
        f.setId("FA9");
        f.setUserId(user.getId());
        f.setType("WEBAUTHN");
        Map<String, Object> setup = provider.beginEnrollment(user, f, Map.of());
        store.save(f);
        Factor loaded = store.get("FA9");
        assertThat(provider.confirmEnrollment(user, loaded, key.create(setup))).isTrue();
        store.save(loaded);   // holds the credential, but is still PENDING: it cannot be challenged or used

        assertThat(provider.issueChallenge(user, store.get("FA9"), "s1")).isEmpty();
    }

    // ── fakes ──────────────────────────────────────────────────────────────────

    static final class Store implements FactorStore {
        final Map<String, Factor> byId = new HashMap<>();

        Factor get(String id) { return copy(byId.get(id)); }

        @Override public synchronized Factor save(Factor f) { byId.put(f.getId(), copy(f)); return f; }
        @Override public synchronized Optional<Factor> findById(String id) { return Optional.ofNullable(byId.get(id)).map(Store::copy); }
        @Override public synchronized List<Factor> findByUserId(String userId) {
            return byId.values().stream().filter(f -> userId.equals(f.getUserId())).map(Store::copy).toList();
        }
        @Override public synchronized void deleteById(String id) { byId.remove(id); }
        @Override public synchronized void deleteByUserId(String userId) { byId.values().removeIf(f -> userId.equals(f.getUserId())); }
        @Override public synchronized boolean advanceCounter(String id, long value, Instant usedAt) {
            Factor f = byId.get(id);
            if (f == null || (f.getCounter() != null && value <= f.getCounter())) return false;
            f.setCounter(value);
            f.setLastUsedAt(usedAt);
            return true;
        }
        @Override public synchronized void touchLastUsedAt(String id, Instant usedAt) { byId.get(id).setLastUsedAt(usedAt); }

        static Factor copy(Factor f) {
            Factor c = new Factor();
            c.setId(f.getId());
            c.setUserId(f.getUserId());
            c.setType(f.getType());
            c.setStatus(f.getStatus());
            c.setLabel(f.getLabel());
            c.setData(new HashMap<>(f.getData()));
            c.setCounter(f.getCounter());
            c.setCreatedAt(f.getCreatedAt());
            c.setLastUsedAt(f.getLastUsedAt());
            return c;
        }
    }

    static final class MutableClock extends Clock {
        private Instant now;
        MutableClock(Instant start) { this.now = start; }
        void advance(Duration d) { now = now.plus(d); }
        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }
}
