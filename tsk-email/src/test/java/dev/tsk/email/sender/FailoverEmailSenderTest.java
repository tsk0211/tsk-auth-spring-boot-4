package dev.tsk.email.sender;

import dev.tsk.email.message.EmailMessage;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FailoverEmailSenderTest {

    private static final class Fake implements EmailSender {
        final String name;
        int sent;
        boolean fail;
        Fake(String name) { this.name = name; }
        @Override public void send(EmailMessage m) {
            if (fail) throw new EmailDeliveryException(name, "MessagingException");
            sent++;
        }
        @Override public String name() { return name; }
    }

    private static final class MutableClock extends Clock {
        Instant now = Instant.parse("2026-11-23T10:00:00Z");
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    private static EmailMessage msg() {
        return EmailMessage.of("a@example.com", "s", null, "t");
    }

    @Test
    void usesTheFirstProviderUntilItsLimitThenTheNext() {
        Fake smtp = new Fake("smtp"), ses = new Fake("ses");
        var chain = new FailoverEmailSender(List.of(new FailoverEmailSender.Link(smtp, 2), new FailoverEmailSender.Link(ses, 0)), new MutableClock());
        for (int i = 0; i < 5; i++) chain.send(msg());
        assertThat(smtp.sent).isEqualTo(2);
        assertThat(ses.sent).isEqualTo(3);
    }

    @Test
    void aFailureFallsThroughAndDoesNotCountAgainstTheLimit() {
        Fake smtp = new Fake("smtp"), ses = new Fake("ses");
        var chain = new FailoverEmailSender(List.of(new FailoverEmailSender.Link(smtp, 2), new FailoverEmailSender.Link(ses, 0)), new MutableClock());
        smtp.fail = true;
        chain.send(msg());
        assertThat(ses.sent).isEqualTo(1);
        smtp.fail = false;
        chain.send(msg());
        chain.send(msg());
        chain.send(msg());
        assertThat(smtp.sent).as("the failed attempt must not have used up the allowance").isEqualTo(2);
        assertThat(ses.sent).isEqualTo(2);
    }

    @Test
    void theCountResetsAtUtcMidnight() {
        MutableClock clock = new MutableClock();
        Fake smtp = new Fake("smtp"), ses = new Fake("ses");
        var chain = new FailoverEmailSender(List.of(new FailoverEmailSender.Link(smtp, 1), new FailoverEmailSender.Link(ses, 0)), clock);
        chain.send(msg());
        chain.send(msg());
        assertThat(smtp.sent).isEqualTo(1);
        clock.now = clock.now.plusSeconds(24 * 3600);
        chain.send(msg());
        assertThat(smtp.sent).isEqualTo(2);
    }

    @Test
    void failsWhenEveryProviderFailsOrIsExhausted() {
        Fake broken = new Fake("smtp");
        broken.fail = true;
        var failing = new FailoverEmailSender(List.of(new FailoverEmailSender.Link(broken, 0)), new MutableClock());
        assertThatThrownBy(() -> failing.send(msg())).isInstanceOf(EmailDeliveryException.class);

        var capped = new FailoverEmailSender(List.of(new FailoverEmailSender.Link(new Fake("only"), 1)), new MutableClock());
        capped.send(msg());
        assertThatThrownBy(() -> capped.send(msg())).isInstanceOf(EmailDeliveryException.class);
    }

    @Test
    void anEmptyChainIsRejected() {
        assertThatThrownBy(() -> new FailoverEmailSender(List.of())).isInstanceOf(IllegalArgumentException.class);
    }
}
