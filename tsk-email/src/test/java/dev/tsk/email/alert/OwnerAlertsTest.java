package dev.tsk.email.alert;

import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.sender.EmailFailure;
import dev.tsk.email.sender.EmailSender;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class OwnerAlertsTest {

    private Instant now = Instant.parse("2026-12-11T10:00:00Z");
    private final Clock clock = new Clock() {
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    };
    private final List<EmailMessage> sent = new ArrayList<>();
    private boolean providerDown;
    private long waiting = 0;
    private final EmailSender transport = new EmailSender() {
        @Override public void send(EmailMessage m) {
            if (providerDown) throw new IllegalStateException("down");
            sent.add(m);
        }
        @Override public String name() { return "smtp"; }
    };

    private OwnerAlerts alerts(int backlog) {
        return new OwnerAlerts("owner@app.test", Duration.ofMinutes(15), backlog, transport, () -> waiting, clock);
    }

    private static EmailFailure dead() {
        return new EmailFailure("smtp", "dead: recipient-rejected", "Your code", "a***@example.com");
    }

    @Test
    void manyProblemsBecomeOneMailPerInterval() {
        OwnerAlerts a = alerts(0);
        a.onFailure(dead());
        a.tick();
        a.onFailure(dead());
        a.onFailure(new EmailFailure("smtp", "bounce: HARD", "Welcome", "b***@example.com"));
        a.tick();
        assertThat(sent).hasSize(1);

        now = now.plus(Duration.ofMinutes(16));
        a.tick();

        assertThat(sent).hasSize(2);
        EmailMessage second = sent.get(1);
        assertThat(second.to()).containsExactly("owner@app.test");
        assertThat(second.type()).isEqualTo(OwnerAlerts.TYPE);
        assertThat(second.subject()).isEqualTo("[Email alert] An email was not delivered and 1 more");
        assertThat(second.text()).contains("(1x)").contains("An email bounced").contains("b***@example.com");
    }

    @Test
    void anAlertThatCannotBeSentIsKeptUntilSendingWorks() {
        OwnerAlerts a = alerts(0);
        providerDown = true;
        a.onFailure(dead());
        a.tick();
        providerDown = false;
        a.tick();

        assertThat(sent).singleElement().extracting(EmailMessage::subject).asString().contains("An email was not delivered");
    }

    @Test
    void warnsAboutAGrowingBacklog() {
        waiting = 25;
        alerts(20).tick();
        assertThat(sent).singleElement().extracting(EmailMessage::text).asString().contains("25 emails are waiting");
    }

    @Test
    void aStoreThatCannotCountIsNotABacklog() {
        waiting = -1;
        alerts(20).tick();
        assertThat(sent).isEmpty();
    }

    @Test
    void anExpiredMessageAndAnUnreachableStoreHaveTheirOwnHeadings() {
        OwnerAlerts a = alerts(0);
        a.onFailure(new EmailFailure("smtp", "dead: expired", "Your code", "a***@example.com"));
        a.onFailure(new EmailFailure("smtp", "store-unreachable: sending directly", "Your code", "a***@example.com"));
        a.tick();
        assertThat(sent.get(0).text()).contains("An email expired before it could be sent")
                .contains("The email outbox store is unreachable");
    }

    @Test
    void nothingToReportMeansNoMail() {
        alerts(20).tick();
        assertThat(sent).isEmpty();
    }
}
