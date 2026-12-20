package dev.tsk.email.outbox;

import dev.tsk.email.message.Attachment;
import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.message.InlineImage;
import dev.tsk.email.sender.EmailDeliveryException;
import dev.tsk.email.sender.EmailFailure;
import dev.tsk.email.sender.EmailSender;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

class EmailOutboxTest {

    /** A clock the test moves by hand. */
    static final class TestClock extends Clock {
        Instant now = Instant.parse("2026-01-01T00:00:00Z");
        @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
        void advance(Duration d) { now = now.plus(d); }
    }

    /** A transport that fails as told, then succeeds. */
    static final class ScriptedSender implements EmailSender {
        final Deque<RuntimeException> failures = new ArrayDeque<>();
        final List<EmailMessage> sent = new CopyOnWriteArrayList<>();
        int calls;
        @Override public synchronized void send(EmailMessage m) {
            calls++;
            RuntimeException f = failures.poll();
            if (f != null) throw f;
            sent.add(m);
        }
        @Override public String name() { return "fake"; }
    }

    private final TestClock clock = new TestClock();
    private final ScriptedSender transport = new ScriptedSender();
    private final InMemoryEmailOutboxStore store = new InMemoryEmailOutboxStore(10);
    private final List<EmailFailure> failures = new ArrayList<>();
    private final RetryPolicy policy = new RetryPolicy(3, Duration.ofSeconds(10), 2.0, Duration.ofMinutes(5));
    private final EmailOutbox outbox = new EmailOutbox(store, transport, policy, EmailOutboxSettings.DEFAULT, failures::add, clock);

    private static EmailMessage msg() {
        return EmailMessage.builder().type("VERIFY_EMAIL").to("alice@example.com").subject("Verify")
                .text("code 123456").html("<p>code 123456</p>").build();
    }

    @Test
    void storesThenSendsWithTheOutboxIdHeader() {
        String id = outbox.enqueue(msg());

        assertThat(transport.sent).isEmpty();
        assertThat(outbox.find(id)).get().extracting(OutboxEntry::status).isEqualTo(OutboxStatus.PENDING);

        assertThat(outbox.drainOnce()).isEqualTo(1);

        assertThat(transport.sent).hasSize(1);
        EmailMessage delivered = transport.sent.get(0);
        assertThat(delivered.headers()).containsEntry(EmailOutbox.ID_HEADER, id);
        assertThat(delivered.text()).isEqualTo("code 123456");
        assertThat(store.activeCount()).isZero();
    }

    @Test
    void retriesWithGrowingBackoffThenSucceeds() {
        transport.failures.add(new EmailDeliveryException("fake", "MailSendException"));
        transport.failures.add(new IllegalStateException("boom"));
        String id = outbox.enqueue(msg());

        outbox.drainOnce();
        OutboxEntry first = outbox.find(id).orElseThrow();
        assertThat(first.attempts()).isEqualTo(1);
        assertThat(first.lastError()).contains("MailSendException");
        Duration wait1 = Duration.between(clock.now, first.nextAttemptAt());
        assertThat(wait1).isBetween(Duration.ofSeconds(8), Duration.ofSeconds(12));

        assertThat(outbox.drainOnce()).isZero(); // not due yet
        clock.advance(wait1);
        outbox.drainOnce();
        OutboxEntry second = outbox.find(id).orElseThrow();
        assertThat(second.attempts()).isEqualTo(2);
        assertThat(second.lastError()).isEqualTo("fake: IllegalStateException");
        Duration wait2 = Duration.between(clock.now, second.nextAttemptAt());
        assertThat(wait2).isBetween(Duration.ofSeconds(16), Duration.ofSeconds(24));

        clock.advance(wait2);
        outbox.drainOnce();
        assertThat(transport.sent).hasSize(1);
        assertThat(failures).isEmpty();
    }

    @Test
    void givesUpAfterTheLastAttemptAndTellsTheListener() {
        for (int i = 0; i < 3; i++) transport.failures.add(new EmailDeliveryException("fake", "MailSendException"));
        String id = outbox.enqueue(msg());

        for (int i = 0; i < 3; i++) {
            outbox.drainOnce();
            clock.advance(Duration.ofMinutes(10));
        }

        OutboxEntry dead = outbox.find(id).orElseThrow();
        assertThat(dead.status()).isEqualTo(OutboxStatus.DEAD);
        assertThat(dead.attempts()).isEqualTo(3);
        assertThat(outbox.deadLetters(10)).extracting(OutboxEntry::id).containsExactly(id);
        assertThat(failures).singleElement().satisfies(f -> {
            assertThat(f.reason()).startsWith("dead: ").contains("MailSendException");
            assertThat(f.maskedRecipient()).isEqualTo("a***@example.com");
            assertThat(f.toString()).doesNotContain("alice").doesNotContain("123456");
        });
        assertThat(transport.calls).isEqualTo(3);
    }

    @Test
    void aPermanentRejectionIsNotRetried() {
        transport.failures.add(new EmailDeliveryException("fake", "recipient-rejected", true));
        String id = outbox.enqueue(msg());

        outbox.drainOnce();

        assertThat(outbox.find(id).orElseThrow().status()).isEqualTo(OutboxStatus.DEAD);
        assertThat(transport.calls).isEqualTo(1);
        assertThat(failures).hasSize(1);
    }

    @Test
    void aDeadMessageCanBeRequeued() {
        transport.failures.add(new EmailDeliveryException("fake", "recipient-rejected", true));
        String id = outbox.enqueue(msg());
        outbox.drainOnce();

        assertThat(outbox.requeue(id)).isTrue();
        outbox.drainOnce();

        assertThat(transport.sent).hasSize(1);
    }

    @Test
    void aFullOutboxDropsAndReports() {
        EmailOutbox tiny = new EmailOutbox(new InMemoryEmailOutboxStore(1), transport, policy,
                EmailOutboxSettings.DEFAULT, failures::add, clock);
        assertThat(tiny.enqueue(msg())).isNotNull();
        assertThat(tiny.enqueue(msg())).isNull();
        assertThat(failures).singleElement().extracting(EmailFailure::reason).isEqualTo("queue-full");
    }

    @Test
    void aHardBounceIsRecordedAndReported() {
        String id = outbox.enqueue(msg());

        assertThat(outbox.recordBounce(id, BounceType.HARD, "550 5.1.1 user unknown")).isTrue();
        assertThat(outbox.recordBounce("unknown", BounceType.HARD, "x")).isFalse();

        assertThat(outbox.find(id).orElseThrow().status()).isEqualTo(OutboxStatus.DEAD);
        assertThat(outbox.drainOnce()).isZero();
        assertThat(failures).singleElement().extracting(EmailFailure::reason).isEqualTo("bounce: HARD");
    }

    @Test
    void anUnreadablePayloadIsDeadNotRetriedForever() {
        store.add(OutboxEntry.pending("bad", "{not json", null, "s", "a***@example.com", clock.now));
        outbox.drainOnce();
        assertThat(store.find("bad").orElseThrow().lastError()).isEqualTo("unreadable-payload");
    }

    @Test
    void workersDeliverInTheBackground() throws Exception {
        CountDownLatch delivered = new CountDownLatch(1);
        EmailSender t = new EmailSender() {
            public void send(EmailMessage m) { delivered.countDown(); }
            public String name() { return "bg"; }
        };
        try (EmailOutbox bg = new EmailOutbox(new InMemoryEmailOutboxStore(10), t, policy,
                new EmailOutboxSettings(1, 5, Duration.ofSeconds(30), Duration.ofMinutes(1), Duration.ZERO),
                null, Clock.systemUTC())) {
            bg.start();
            bg.enqueue(msg()); // woken at once, not after the 30s poll
            assertThat(delivered.await(5, TimeUnit.SECONDS)).isTrue();
        }
    }

    @Test
    void codecRoundTripsEveryPart() {
        EmailMessage m = EmailMessage.builder().type("INVITE").to("a@example.com").to("b@example.com").cc("c@example.com")
                .bcc("d@example.com").from("noreply@example.com", "App").replyTo("help@example.com").subject("Hi")
                .html("<p>Hi <img src=\"cid:logo\"></p>").text("Hi").header("List-Unsubscribe", "<https://x.example/u>")
                .attachment(new Attachment("a.pdf", "application/pdf", new byte[]{1, 2, 3}))
                .inlineImage(new InlineImage("logo", "image/png", new byte[]{9, 8})).build();

        EmailMessage back = EmailMessageCodec.decode(EmailMessageCodec.encode(m));

        assertThat(back.to()).isEqualTo(m.to());
        assertThat(back.cc()).isEqualTo(m.cc());
        assertThat(back.bcc()).isEqualTo(m.bcc());
        assertThat(back.from()).isEqualTo("noreply@example.com");
        assertThat(back.fromName()).isEqualTo("App");
        assertThat(back.replyTo()).isEqualTo("help@example.com");
        assertThat(back.type()).isEqualTo("INVITE");
        assertThat(back.html()).isEqualTo(m.html());
        assertThat(back.headers()).isEqualTo(m.headers());
        assertThat(back.attachments().get(0).content()).containsExactly(1, 2, 3);
        assertThat(back.inlineImages().get(0).content()).containsExactly(9, 8);
    }

    @Test
    void retryPolicyIsCappedAndValidated() {
        RetryPolicy p = new RetryPolicy(10, Duration.ofSeconds(1), 10, Duration.ofSeconds(60));
        assertThat(p.delayAfter(9)).isLessThanOrEqualTo(Duration.ofSeconds(60));
        assertThat(p.exhausted(9)).isFalse();
        assertThat(p.exhausted(10)).isTrue();
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> new RetryPolicy(0, Duration.ofSeconds(1), 2, Duration.ofSeconds(1)))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
