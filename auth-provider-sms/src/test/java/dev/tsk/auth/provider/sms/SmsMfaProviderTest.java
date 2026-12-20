package dev.tsk.auth.provider.sms;

import dev.tsk.auth.core.mfa.FactorException;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.model.FactorStatus;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.port.SmsSender;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SmsMfaProviderTest {

    private static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes();

    private Store store;
    private Outbox outbox;
    private MutableClock clock;
    private SmsMfaProperties props;
    private SmsMfaProvider provider;
    private BaseUser user;

    @BeforeEach
    void setUp() {
        store = new Store();
        outbox = new Outbox();
        clock = new MutableClock(Instant.parse("2026-01-01T12:00:00Z"));
        props = new SmsMfaProperties();
        props.setSenderName("Acme");
        provider = new SmsMfaProvider(store, outbox, props, KEY, clock);
        user = new BaseUser();
        user.setId("u1");
        user.setPhoneNumber("+1 (415) 555-0123");
    }

    @Test
    void itNamesItsTypeAndABlankRequestFallsBackToTheAccountNumber() {
        assertThat(provider.mfaType()).isEqualTo(SmsMfaProvider.TYPE);
        assertThat(provider.sendsMessages()).isTrue();

        Factor f = new Factor();
        f.setId("FB1");
        f.setUserId("u1");
        provider.beginEnrollment(user, f, Map.of("phone", "  "));
        assertThat(f.data("phone")).isEqualTo("+14155550123");
    }

    @Test
    void propertiesKeepTheirValuesInsideSafeBounds() {
        SmsMfaProperties p = new SmsMfaProperties();
        p.setEnabled(true);
        p.setCodeLength(2);
        p.setCodeExpiryMinutes(0);
        p.setMaxAttempts(0);
        p.setResendCooldownSeconds(-5);
        assertThat(p.isEnabled()).isTrue();
        assertThat(p.getCodeLength()).isEqualTo(4);
        assertThat(p.getCodeExpiryMinutes()).isEqualTo(1);
        assertThat(p.getMaxAttempts()).isEqualTo(1);
        assertThat(p.getResendCooldownSeconds()).isZero();
        p.setCodeLength(99);
        assertThat(p.getCodeLength()).isEqualTo(10);
    }

    private Factor active() {
        Factor f = new Factor();
        f.setId("FA1");
        f.setUserId("u1");
        f.setType("SMS");
        f.setStatus(FactorStatus.ACTIVE);
        f.data("phone", "+14155550123");
        store.save(f);
        return store.byId.get("FA1");
    }

    private Factor fresh() { return Store.copy(store.byId.get("FA1")); }

    @Test
    void enrollmentTextsADigitCodeToTheAccountNumberInInternationalFormat() {
        Factor f = new Factor();
        f.setId("FA1");

        Map<String, Object> setup = provider.beginEnrollment(user, f, Map.of());

        assertThat(outbox.sent).hasSize(1);
        assertThat(outbox.sent.get(0).to()).isEqualTo("+14155550123");
        assertThat(outbox.sent.get(0).message()).startsWith("Acme code: ");
        assertThat(outbox.lastCode()).matches("[0-9]{6}");
        assertThat(f.getData().values()).noneMatch(v -> v.contains(outbox.lastCode()));
        assertThat((String) setup.get("phone")).startsWith("+14").endsWith("23").contains("*").doesNotContain("5550");
        assertThat(f.getLabel()).startsWith("Phone +14");
    }

    @Test
    void aNumberIsRequiredAndMustBeInternational() {
        BaseUser noPhone = new BaseUser();
        noPhone.setId("u2");
        Factor f = new Factor();
        f.setId("FA2");

        assertThatThrownBy(() -> provider.beginEnrollment(noPhone, f, Map.of())).isInstanceOf(FactorException.class);
        assertThatThrownBy(() -> provider.beginEnrollment(noPhone, f, Map.of("phone", "4155550123"))).isInstanceOf(FactorException.class);
        assertThatThrownBy(() -> provider.beginEnrollment(noPhone, f, Map.of("phone", "+0123"))).isInstanceOf(FactorException.class);
        assertThat(outbox.sent).isEmpty();

        provider.beginEnrollment(noPhone, f, Map.of("phone", "0044 20 7946 0958"));
        assertThat(outbox.sent.get(0).to()).isEqualTo("+442079460958");
    }

    @Test
    void enrollmentFailsWhenTheTextCannotBeSent() {
        outbox.failing = true;
        Factor f = new Factor();
        f.setId("FA1");
        assertThatThrownBy(() -> provider.beginEnrollment(user, f, Map.of())).isInstanceOf(FactorException.class);
    }

    @Test
    void confirmingWithTheTextedCodeWorksOnce() {
        Factor f = new Factor();
        f.setId("FA1");
        f.setUserId("u1");
        f.setType("SMS");
        provider.beginEnrollment(user, f, Map.of());
        store.save(f);
        String code = outbox.lastCode();

        assertThat(provider.confirmEnrollment(user, fresh(), "000000x")).isFalse();
        assertThat(provider.confirmEnrollment(user, fresh(), code)).isTrue();
        assertThat(provider.confirmEnrollment(user, fresh(), code)).isFalse();
    }

    @Test
    void aLoginChallengeIsBoundToThatLoginAndSingleUse() {
        active();
        Map<String, Object> out = provider.issueChallenge(user, fresh(), "s1");
        String code = outbox.lastCode();

        assertThat(out).containsEntry("sent", true);
        assertThat(provider.verify(user, fresh(), code, "s2")).isFalse();
        assertThat(provider.verify(user, fresh(), code, "s1")).isTrue();
        assertThat(provider.verify(user, fresh(), code, "s1")).isFalse();
    }

    @Test
    void wrongGuessesBurnTheCodeAndTheCooldownStopsTextFlooding() {
        active();
        provider.issueChallenge(user, fresh(), "s1");
        String code = outbox.lastCode();

        assertThat(provider.issueChallenge(user, fresh(), "s1")).containsEntry("sent", false);
        assertThat(outbox.sent).hasSize(1);

        for (int i = 0; i < props.getMaxAttempts(); i++) provider.verify(user, fresh(), "999999", "s1");
        assertThat(provider.verify(user, fresh(), code, "s1")).isFalse();

        clock.advance(Duration.ofSeconds(props.getResendCooldownSeconds() + 1));
        assertThat(provider.issueChallenge(user, fresh(), "s1")).containsEntry("sent", true);
        assertThat(outbox.sent).hasSize(2);
    }

    @Test
    void anExpiredCodeIsRejected() {
        active();
        provider.issueChallenge(user, fresh(), "s1");
        String code = outbox.lastCode();
        clock.advance(Duration.ofMinutes(props.getCodeExpiryMinutes()).plusSeconds(1));
        assertThat(provider.verify(user, fresh(), code, "s1")).isFalse();
    }

    @Test
    void itRefusesToStartWithoutAKey() {
        assertThatThrownBy(() -> new SmsMfaProvider(store, outbox, props, null, clock))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("master-secret");
    }

    @Test
    void theStubSenderMasksTheNumber() {
        assertThat(LoggingSmsSender.mask("+14155550123")).isEqualTo("+14*******23");
        assertThat(LoggingSmsSender.mask(null)).isEqualTo("****");
    }

    // ── fakes ──────────────────────────────────────────────────────────────────

    record Text(String to, String message) {}

    static final class Outbox implements SmsSender {
        private static final Pattern CODE = Pattern.compile("code: (\\S+)$");
        final List<Text> sent = new ArrayList<>();
        boolean failing;

        @Override public void send(String phoneNumber, String message) {
            if (failing) throw new IllegalStateException("gateway down");
            sent.add(new Text(phoneNumber, message));
        }

        String lastCode() {
            Matcher m = CODE.matcher(sent.get(sent.size() - 1).message());
            assertThat(m.find()).isTrue();
            return m.group(1);
        }
    }

    static final class Store implements FactorStore {
        final Map<String, Factor> byId = new HashMap<>();

        @Override public Factor save(Factor f) { byId.put(f.getId(), copy(f)); return f; }
        @Override public Optional<Factor> findById(String id) { return Optional.ofNullable(byId.get(id)).map(Store::copy); }
        @Override public List<Factor> findByUserId(String userId) { return byId.values().stream().map(Store::copy).toList(); }
        @Override public void deleteById(String id) { byId.remove(id); }
        @Override public void deleteByUserId(String userId) { byId.clear(); }
        @Override public boolean advanceCounter(String id, long value, Instant usedAt) { return false; }
        @Override public void touchLastUsedAt(String id, Instant usedAt) { }

        static Factor copy(Factor f) {
            Factor c = new Factor();
            c.setId(f.getId());
            c.setUserId(f.getUserId());
            c.setType(f.getType());
            c.setStatus(f.getStatus());
            c.setLabel(f.getLabel());
            c.setData(new HashMap<>(f.getData()));
            c.setCounter(f.getCounter());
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
