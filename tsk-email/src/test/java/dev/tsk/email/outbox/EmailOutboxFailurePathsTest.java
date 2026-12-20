package dev.tsk.email.outbox;

import dev.tsk.email.async.EmailAsyncExecutor;
import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.sender.EmailFailure;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** What the outbox does when its store, its listener or a direct send fails. */
class EmailOutboxFailurePathsTest {

    /** Runs a task on the caller's thread, or refuses it when told to. */
    static final class InlineExecutor extends EmailAsyncExecutor {
        boolean accept = true;
        final List<String> described = new ArrayList<>();
        InlineExecutor() { super(1, 1); }
        @Override public boolean submit(String description, Runnable task) {
            described.add(description);
            if (!accept) return false;
            try {
                task.run();
            } catch (RuntimeException ignored) {
                // the real executor logs and swallows it
            }
            return true;
        }
    }

    /** A store that can't be reached. */
    static final class DownStore extends InMemoryEmailOutboxStore {
        DownStore() { super(10); }
        @Override public synchronized boolean add(OutboxEntry entry) { throw new IllegalStateException("db down"); }
    }

    private final EmailOutboxTest.TestClock clock = new EmailOutboxTest.TestClock();
    private final EmailOutboxTest.ScriptedSender transport = new EmailOutboxTest.ScriptedSender();
    private final RetryPolicy policy = new RetryPolicy(3, Duration.ofSeconds(10), 2.0, Duration.ofMinutes(5));
    private final List<EmailFailure> failures = new ArrayList<>();
    private final InlineExecutor fallback = new InlineExecutor();

    private static EmailMessage msg() {
        return EmailMessage.builder().type("OTP").to("alice@example.com").subject("Code").text("123456").build();
    }

    private EmailOutbox withFallback(EmailOutboxStore store) {
        return new EmailOutbox(store, transport, policy, EmailOutboxSettings.DEFAULT, failures::add, clock,
                new EmailOutboxOptions(PayloadSeal.NONE, ExpiryPolicy.NEVER, fallback));
    }

    private List<String> reasons() { return failures.stream().map(EmailFailure::reason).toList(); }

    @Test
    void anUnreachableStoreSendsOnceDirectlyAndSaysSo() {
        assertThat(withFallback(new DownStore()).enqueue(msg())).isNull();

        assertThat(transport.sent).hasSize(1);
        assertThat(reasons()).containsExactly("store-unreachable: sending directly");
        assertThat(fallback.described).singleElement().asString().startsWith("direct email to ").doesNotContain("alice@");
    }

    @Test
    void aFailedDirectSendIsReported() {
        transport.failures.add(new IllegalStateException("smtp down"));

        withFallback(new DownStore()).enqueue(msg());

        assertThat(transport.sent).isEmpty();
        assertThat(reasons()).containsExactly("store-unreachable: sending directly", "store-unreachable: direct send failed");
    }

    @Test
    void aDirectSendTheExecutorRefusesIsReportedAsDropped() {
        fallback.accept = false;

        withFallback(new DownStore()).enqueue(msg());

        assertThat(transport.calls).isZero();
        assertThat(reasons()).containsExactly("store-unreachable: sending directly", "store-unreachable: dropped");
    }

    @Test
    void withoutAFallbackTheStoreFailureReachesTheCaller() {
        EmailOutbox outbox = new EmailOutbox(new DownStore(), transport, policy, EmailOutboxSettings.DEFAULT, failures::add, clock, null);
        assertThatThrownBy(() -> outbox.enqueue(msg())).hasMessage("db down");
    }

    @Test
    void aBrokenListenerNeverAffectsDelivery() {
        InMemoryEmailOutboxStore full = new InMemoryEmailOutboxStore(1) {
            @Override public synchronized boolean add(OutboxEntry entry) { return false; }
        };
        EmailOutbox outbox = new EmailOutbox(full, transport, policy, EmailOutboxSettings.DEFAULT,
                f -> { throw new IllegalStateException("listener broke"); }, clock);

        assertThatCode(() -> assertThat(outbox.enqueue(msg())).isNull()).doesNotThrowAnyException();
    }

    @Test
    void aSendAfterTheLeaseEndedStillCountsAsSent() {
        InMemoryEmailOutboxStore lateStore = new InMemoryEmailOutboxStore(10) {
            @Override public synchronized boolean markSent(String id, Instant leaseUntil, Instant now) { return false; }
        };
        EmailOutbox outbox = new EmailOutbox(lateStore, transport, policy, EmailOutboxSettings.DEFAULT, failures::add, clock);
        outbox.enqueue(msg());

        assertThat(outbox.drainOnce()).isEqualTo(1);
        assertThat(transport.sent).hasSize(1);
        assertThat(failures).isEmpty();
    }

    @Test
    void closingClosesAttachedResourcesEvenWhenOneFails() {
        EmailOutbox outbox = new EmailOutbox(new InMemoryEmailOutboxStore(10), transport, policy, EmailOutboxSettings.DEFAULT, failures::add, clock);
        List<String> closed = new ArrayList<>();
        outbox.attach(() -> { throw new IllegalStateException("close failed"); });
        outbox.attach(() -> closed.add("second"));
        outbox.start();

        assertThatCode(outbox::close).doesNotThrowAnyException();
        assertThat(closed).containsExactly("second");
        assertThatCode(outbox::close).doesNotThrowAnyException();
        fallback.close();
    }
}
