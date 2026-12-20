package dev.tsk.email.outbox;

import dev.tsk.email.async.EmailAsyncExecutor;
import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.sender.EmailFailure;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Encryption at rest, per-type expiry and the direct send when the store is down. */
class EmailOutboxOptionsTest {

    private final EmailOutboxTest.TestClock clock = new EmailOutboxTest.TestClock();
    private final EmailOutboxTest.ScriptedSender transport = new EmailOutboxTest.ScriptedSender();
    private final InMemoryEmailOutboxStore store = new InMemoryEmailOutboxStore(10);
    private final List<EmailFailure> failures = new ArrayList<>();
    private final RetryPolicy policy = new RetryPolicy(3, Duration.ofSeconds(10), 2.0, Duration.ofMinutes(5));

    private EmailOutbox outbox(EmailOutboxStore s, EmailOutboxOptions options) {
        return new EmailOutbox(s, transport, policy, EmailOutboxSettings.DEFAULT, failures::add, clock, options);
    }

    private static EmailMessage msg(String type) {
        return EmailMessage.builder().type(type).to("alice@example.com").subject("Your code").text("code 123456").build();
    }

    private static PayloadSeal aes() {
        byte[] k = new byte[32];
        new SecureRandom().nextBytes(k);
        return new AesGcmPayloadSeal(Base64.getEncoder().encodeToString(k), List.of());
    }

    @Test
    void anEncryptedOutboxStoresNoReadableCodeAndStillDelivers() {
        EmailOutbox o = outbox(store, new EmailOutboxOptions(aes(), null, null));
        String id = o.enqueue(msg("OTP"));

        assertThat(store.find(id).orElseThrow().payload()).startsWith("tsk1:").doesNotContain("123456");
        o.drainOnce();
        assertThat(transport.sent).singleElement().extracting(EmailMessage::text).isEqualTo("code 123456");
    }

    @Test
    void aPayloadStoredWithoutEncryptionIsNotSentOnceEncryptionIsOn() {
        String id = outbox(store, EmailOutboxOptions.DEFAULT).enqueue(msg("OTP"));
        outbox(store, new EmailOutboxOptions(aes(), null, null)).drainOnce();

        assertThat(transport.sent).isEmpty();
        assertThat(store.find(id).orElseThrow().status()).isEqualTo(OutboxStatus.DEAD);
        assertThat(store.find(id).orElseThrow().lastError()).isEqualTo("unreadable-payload");
    }

    @Test
    void aCodeThatOutlivedItsUseIsGivenUpOnInsteadOfSent() {
        ExpiryPolicy expiry = new ExpiryPolicy(Map.of("OTP", Duration.ofMinutes(10)), Duration.ofHours(24));
        EmailOutbox o = outbox(store, new EmailOutboxOptions(null, expiry, null));
        transport.failures.add(new IllegalStateException("smtp down"));
        String otp = o.enqueue(msg("OTP"));
        String other = o.enqueue(msg("NEWSLETTER"));
        o.drainOnce();                                        // first attempt of the code fails

        clock.advance(Duration.ofMinutes(11));
        o.drainOnce();

        assertThat(store.find(otp).orElseThrow().status()).isEqualTo(OutboxStatus.DEAD);
        assertThat(store.find(otp).orElseThrow().lastError()).isEqualTo("expired");
        assertThat(failures).extracting(EmailFailure::reason).contains("dead: expired");
        assertThat(transport.sent).extracting(m -> m.headers().get(EmailOutbox.ID_HEADER)).containsExactly(other);
    }

    @Test
    void typesAreMatchedWhateverTheirCaseAndNoExpiryMeansNever() {
        ExpiryPolicy p = new ExpiryPolicy(Map.of("otp", Duration.ofMinutes(10)), Duration.ZERO);
        Instant t = Instant.parse("2026-01-01T00:00:00Z");
        assertThat(p.expired("OTP", t, t.plus(Duration.ofMinutes(10)))).isTrue();
        assertThat(p.expired("OTP", t, t.plus(Duration.ofMinutes(9)))).isFalse();
        assertThat(p.expired("OTHER", t, t.plus(Duration.ofDays(365)))).isFalse();
        assertThat(ExpiryPolicy.NEVER.expired("OTP", t, t.plus(Duration.ofDays(365)))).isFalse();
    }

    /** A store that cannot be reached. */
    private final EmailOutboxStore down = new InMemoryEmailOutboxStore(10) {
        @Override public synchronized boolean add(OutboxEntry entry) { throw new IllegalStateException("connection refused"); }
    };

    @Test
    void whenTheStoreIsDownTheMessageGetsOneDirectAttempt() throws Exception {
        try (EmailAsyncExecutor executor = new EmailAsyncExecutor(1, 10)) {
            EmailOutbox o = outbox(down, new EmailOutboxOptions(null, null, executor));

            assertThat(o.enqueue(msg("OTP"))).isNull();

            for (int i = 0; i < 500 && transport.sent.isEmpty(); i++) Thread.sleep(10);
            assertThat(transport.sent).hasSize(1);
            assertThat(transport.sent.get(0).headers()).doesNotContainKey(EmailOutbox.ID_HEADER);
            assertThat(failures).extracting(EmailFailure::reason).contains("store-unreachable: sending directly");
        }
    }

    @Test
    void withoutTheFallbackTheStoresErrorReachesTheCaller() {
        EmailOutbox o = outbox(down, EmailOutboxOptions.DEFAULT);
        assertThatThrownBy(() -> o.enqueue(msg("OTP"))).hasMessage("connection refused");
        assertThat(transport.calls).isZero();
    }
}
