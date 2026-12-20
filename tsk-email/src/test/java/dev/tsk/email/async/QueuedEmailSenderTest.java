package dev.tsk.email.async;

import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.sender.EmailDeliveryException;
import dev.tsk.email.sender.EmailFailure;
import dev.tsk.email.sender.EmailSender;
import dev.tsk.email.sender.QueuedEmailSender;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

class QueuedEmailSenderTest {

    private static EmailMessage msg(String subject) {
        return EmailMessage.of("alice@example.com", subject, null, "t");
    }

    @Test
    void deliversInTheBackground() throws Exception {
        CountDownLatch delivered = new CountDownLatch(1);
        List<String> threads = new CopyOnWriteArrayList<>();
        EmailSender delegate = new EmailSender() {
            public void send(EmailMessage m) { threads.add(Thread.currentThread().getName()); delivered.countDown(); }
            public String name() { return "fake"; }
        };
        try (EmailAsyncExecutor ex = new EmailAsyncExecutor(1, 5)) {
            new QueuedEmailSender(delegate, ex, null).send(msg("Hi"));
            assertThat(delivered.await(5, TimeUnit.SECONDS)).isTrue();
        }
        assertThat(threads).hasSize(1).allMatch(n -> n.startsWith("tsk-email-"));
    }

    @Test
    void reportsDeliveryFailureWithoutLeakingTheAddress() throws Exception {
        List<EmailFailure> failures = new CopyOnWriteArrayList<>();
        CountDownLatch reported = new CountDownLatch(1);
        EmailSender delegate = new EmailSender() {
            public void send(EmailMessage m) { throw new EmailDeliveryException("fake", "MailSendException"); }
            public String name() { return "fake"; }
        };
        try (EmailAsyncExecutor ex = new EmailAsyncExecutor(1, 5)) {
            new QueuedEmailSender(delegate, ex, f -> { failures.add(f); reported.countDown(); }).send(msg("Verify"));
            assertThat(reported.await(5, TimeUnit.SECONDS)).isTrue();
        }
        EmailFailure f = failures.get(0);
        assertThat(f.provider()).isEqualTo("fake");
        assertThat(f.reason()).contains("MailSendException");
        assertThat(f.subject()).isEqualTo("Verify");
        assertThat(f.maskedRecipient()).isEqualTo("a***@example.com");
        assertThat(f.toString()).doesNotContain("alice");
    }

    @Test
    void dropsWhenTheQueueIsFullAndTellsTheListener() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch firstRunning = new CountDownLatch(1);
        List<EmailFailure> failures = new CopyOnWriteArrayList<>();
        EmailSender blocking = new EmailSender() {
            public void send(EmailMessage m) {
                firstRunning.countDown();
                try { release.await(10, TimeUnit.SECONDS); } catch (InterruptedException ignored) { }
            }
            public String name() { return "fake"; }
        };
        try (EmailAsyncExecutor ex = new EmailAsyncExecutor(1, 1)) {
            QueuedEmailSender queued = new QueuedEmailSender(blocking, ex, failures::add);
            queued.send(msg("one"));
            assertThat(firstRunning.await(5, TimeUnit.SECONDS)).isTrue();
            queued.send(msg("two"));   // fills the queue
            queued.send(msg("three")); // dropped
            assertThat(failures).hasSize(1);
            assertThat(failures.get(0).reason()).isEqualTo("queue-full");
            assertThat(failures.get(0).subject()).isEqualTo("three");
            release.countDown();
        }
    }

    @Test
    void aBrokenListenerNeverAffectsTheCaller() {
        EmailSender failing = new EmailSender() {
            public void send(EmailMessage m) { throw new EmailDeliveryException("fake", "x"); }
            public String name() { return "fake"; }
        };
        try (EmailAsyncExecutor ex = new EmailAsyncExecutor(1, 1)) {
            QueuedEmailSender queued = new QueuedEmailSender(failing, ex, f -> { throw new IllegalStateException("listener bug"); });
            org.junit.jupiter.api.Assertions.assertDoesNotThrow(() -> {
                queued.send(msg("a"));
                queued.send(msg("b"));
                queued.send(msg("c"));
                queued.send(msg("d"));
            });
        }
    }
}
