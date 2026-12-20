package dev.tsk.auth.provider.totp;

import dev.samstevens.totp.code.DefaultCodeGenerator;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.model.FactorStatus;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.port.TotpSecretEncryptor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * TOTP enrolment and verification, including replay protection.
 *
 * The clock is movable so tests can cross 30-second step boundaries, and the store is an in-memory fake
 * that honours the FactorStore contract (in particular the atomic compare-and-set in
 * {@code advanceCounter}). Each check loads a fresh copy of the factor from the store, as the factor
 * service does. The key case is "replay after the clock ticks over": a code from step N must stay
 * rejected during step N+1, even though it is still inside the ±1 drift window.
 */
class TotpMfaProviderTest {

    private static final String SECRET = "JBSWY3DPEHPK3PXP"; // fixed test secret (base32)
    private static final long STEP0 = 1_000_000L;            // an arbitrary step index to anchor the clock on

    private MovableClock clock;
    private FakeFactorStore store;
    private TotpMfaProvider provider;
    private BaseUser user;

    @BeforeEach
    void setUp() {
        clock = new MovableClock(STEP0);
        store = new FakeFactorStore();
        Factor factor = new Factor();
        factor.setId("FA1");
        factor.setUserId("user-1");
        factor.setType("TOTP");
        factor.setStatus(FactorStatus.ACTIVE);
        factor.data("secret", SECRET); // "encrypted" is a no-op for this fake
        store.put(factor);
        provider = new TotpMfaProvider(store, new PassthroughEncryptor(), "TSK Test", clock);
        user = new BaseUser();
        user.setId("user-1");
        user.setEmail("alice@example.com");
    }

    private boolean verify(String code) {
        return provider.verify(user, store.findById("FA1").orElseThrow(), code, "s");
    }

    @Test
    @DisplayName("the current valid code succeeds and records its step")
    void currentCodeSucceeds() {
        assertThat(verify(codeAt(STEP0))).isTrue();
        assertThat(store.current().getCounter()).isEqualTo(STEP0);
        assertThat(store.current().getLastUsedAt()).isNotNull();
    }

    @Test
    @DisplayName("a wrong code, and a blank or null code, are rejected")
    void wrongAndBlankRejected() {
        assertThat(verify("000000")).isFalse();
        assertThat(verify("")).isFalse();
        assertThat(verify(null)).isFalse();
        assertThat(store.current().getCounter()).isNull();
    }

    @Test
    @DisplayName("replay: the same code is rejected within the same step")
    void replayInSameStepRejected() {
        String code = codeAt(STEP0);
        assertThat(verify(code)).isTrue();
        assertThat(verify(code)).isFalse();
    }

    @Test
    @DisplayName("replay: a used code is STILL rejected after the clock ticks into the next step")
    void replayAfterClockTicksRejected() {
        String code = codeAt(STEP0);
        assertThat(verify(code)).isTrue();

        clock.setStep(STEP0 + 1);   // step N's code is still inside the ±1 drift window here
        assertThat(verify(code)).isFalse();

        clock.setStep(STEP0 + 2);   // and now it is outside the window altogether
        assertThat(verify(code)).isFalse();
    }

    @Test
    @DisplayName("a genuinely newer code is accepted after an earlier one was used")
    void newerCodeAccepted() {
        assertThat(verify(codeAt(STEP0))).isTrue();
        clock.setStep(STEP0 + 1);
        assertThat(verify(codeAt(STEP0 + 1))).isTrue();
        assertThat(store.current().getCounter()).isEqualTo(STEP0 + 1);
    }

    @Test
    @DisplayName("an older code is rejected once a newer step has been used")
    void olderCodeRejectedAfterNewerUsed() {
        // user's phone is a step ahead: code for step N+1 is used while the server clock is still at N
        assertThat(verify(codeAt(STEP0 + 1))).isTrue();
        assertThat(verify(codeAt(STEP0))).isFalse();
    }

    @Test
    @DisplayName("drift tolerance: the previous and next step's codes are accepted once; two steps away is not")
    void toleranceWindow() {
        assertThat(verify(codeAt(STEP0 - 1))).isTrue();     // previous step, never used
        store.current().setCounter(null);
        assertThat(verify(codeAt(STEP0 + 1))).isTrue();     // next step
        store.current().setCounter(null);
        assertThat(verify(codeAt(STEP0 + 2))).isFalse();    // outside ±1
        assertThat(verify(codeAt(STEP0 - 2))).isFalse();
    }

    @Test
    @DisplayName("concurrent submissions of the same fresh code: exactly one succeeds")
    void concurrentSameCodeOnlyOneWins() throws Exception {
        String code = codeAt(STEP0);
        int threads = 8;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch go = new CountDownLatch(1);
        AtomicInteger successes = new AtomicInteger();
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                futures.add(pool.submit(() -> {
                    go.await();
                    if (verify(code)) successes.incrementAndGet();
                    return null;
                }));
            }
            go.countDown();
            for (Future<?> f : futures) f.get();
        } finally {
            pool.shutdownNow();
        }
        assertThat(successes.get()).isEqualTo(1);
    }

    @Test
    @DisplayName("a store that says the step was already advanced (lost the race) makes verify() fail")
    void losingTheCompareAndSetFails() {
        store.forceAdvanceResult = false;
        assertThat(verify(codeAt(STEP0))).isFalse();
    }

    @Test
    @DisplayName("a factor with no secret fails safely")
    void noSecretFails() {
        store.current().getData().remove("secret");
        assertThat(verify(codeAt(STEP0))).isFalse();
    }

    // ── enrolment ─────────────────────────────────────────────────────────────

    private Factor pending() {
        Factor f = new Factor();
        f.setId("FA2");
        f.setUserId("user-1");
        f.setType("TOTP");
        return f;
    }

    @Test
    @DisplayName("beginEnrollment stores an encrypted secret and returns the secret and a QR uri once")
    void beginEnrollmentFillsFactorAndReturnsSetup() {
        Factor f = pending();
        TotpSecretEncryptor marking = new TotpSecretEncryptor() {
            @Override public String encrypt(String raw) { return "enc:" + raw; }
            @Override public String decrypt(String enc) { return enc.substring(4); }
        };
        TotpMfaProvider p = new TotpMfaProvider(store, marking, "TSK Test", clock);

        Map<String, Object> setup = p.beginEnrollment(user, f, Map.of());

        String secret = (String) setup.get("secret");
        assertThat(secret).matches("[A-Z2-7]+");
        assertThat(f.data("secret")).isEqualTo("enc:" + secret);
        assertThat((String) setup.get("qrUri"))
                .startsWith("otpauth://totp/")
                .contains("secret=" + secret)
                .contains("issuer=TSK%20Test");
        assertThat(f.getLabel()).isEqualTo("Authenticator app");
    }

    @Test
    @DisplayName("confirmEnrollment accepts the right code, records its step, and that code cannot then log in")
    void confirmEnrollmentRecordsStep() {
        Factor f = pending();
        f.data("secret", SECRET);

        assertThat(provider.confirmEnrollment(user, f, codeAt(STEP0))).isTrue();
        assertThat(f.getCounter()).isEqualTo(STEP0);

        f.setStatus(FactorStatus.ACTIVE);
        store.put(f);
        assertThat(provider.verify(user, store.findById("FA2").orElseThrow(), codeAt(STEP0), "s")).isFalse();
    }

    @Test
    @DisplayName("confirmEnrollment rejects a wrong or missing proof")
    void confirmEnrollmentRejectsWrongCode() {
        Factor f = pending();
        f.data("secret", SECRET);
        assertThat(provider.confirmEnrollment(user, f, "000000")).isFalse();
        assertThat(provider.confirmEnrollment(user, f, null)).isFalse();
        assertThat(f.getCounter()).isNull();
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    private static String codeAt(long step) {
        try {
            return new DefaultCodeGenerator().generate(SECRET, step);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static final class MovableClock extends Clock {
        private volatile Instant now;

        MovableClock(long step) { setStep(step); }

        /** Positions the clock in the middle of the given 30-second step. */
        void setStep(long step) { this.now = Instant.ofEpochSecond(step * TotpMfaProvider.TIME_STEP_SECONDS + 15); }

        @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    /** In-memory store honouring the port's contract; the compare-and-set is atomic (synchronized). */
    private static final class FakeFactorStore implements FactorStore {
        private final java.util.Map<String, Factor> byId = new java.util.LinkedHashMap<>();
        Boolean forceAdvanceResult;   // null = real behaviour

        synchronized void put(Factor f) { byId.put(f.getId(), copy(f)); }
        synchronized Factor current() { return byId.get("FA1"); }

        @Override public synchronized Factor save(Factor f) { put(f); return f; }
        @Override public synchronized Optional<Factor> findById(String id) {
            return Optional.ofNullable(byId.get(id)).map(FakeFactorStore::copy);
        }
        @Override public synchronized List<Factor> findByUserId(String userId) {
            return byId.values().stream().filter(f -> userId.equals(f.getUserId())).map(FakeFactorStore::copy).toList();
        }
        @Override public synchronized void deleteById(String id) { byId.remove(id); }
        @Override public synchronized void deleteByUserId(String userId) { byId.values().removeIf(f -> userId.equals(f.getUserId())); }

        @Override
        public synchronized boolean advanceCounter(String id, long value, Instant usedAt) {
            if (forceAdvanceResult != null) return forceAdvanceResult;
            Factor f = byId.get(id);
            if (f == null) return false;
            if (f.getCounter() != null && value <= f.getCounter()) return false;
            f.setCounter(value);
            f.setLastUsedAt(usedAt);
            return true;
        }

        @Override public synchronized void touchLastUsedAt(String id, Instant usedAt) {
            Factor f = byId.get(id);
            if (f != null) f.setLastUsedAt(usedAt);
        }

        private static Factor copy(Factor f) {
            Factor c = new Factor();
            c.setId(f.getId());
            c.setUserId(f.getUserId());
            c.setType(f.getType());
            c.setStatus(f.getStatus());
            c.setLabel(f.getLabel());
            c.setData(new java.util.HashMap<>(f.getData()));
            c.setCounter(f.getCounter());
            c.setCreatedAt(f.getCreatedAt());
            c.setLastUsedAt(f.getLastUsedAt());
            return c;
        }
    }

    /** No-op "encryption" — keeps the test focused on TotpMfaProvider's own verification logic. */
    private static class PassthroughEncryptor implements TotpSecretEncryptor {
        @Override public String encrypt(String raw) { return raw; }
        @Override public String decrypt(String encrypted) { return encrypted; }
    }
}
