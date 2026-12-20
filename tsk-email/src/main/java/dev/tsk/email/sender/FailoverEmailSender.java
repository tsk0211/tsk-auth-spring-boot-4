package dev.tsk.email.sender;

import dev.tsk.email.message.EmailMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Sends through an ordered chain of providers. A provider with a daily limit is used until it has sent that many
 * messages today (UTC), then the next one takes over. A provider that fails is skipped for that message too, so an
 * exhausted or broken free tier degrades to the next provider instead of losing the mail.
 *
 * <p>The count is in memory: it resets on restart and is per instance. That is safe because a failure also moves on
 * to the next provider, so a provider's own cap being hit early just shows up as a failure. Several instances sharing
 * one cap would need a shared counter.
 */
public class FailoverEmailSender implements EmailSender {

    private static final Logger log = LoggerFactory.getLogger(FailoverEmailSender.class);

    /** One link in the chain; {@code dailyLimit <= 0} means unlimited. */
    public record Link(EmailSender sender, int dailyLimit) {}

    private static final class Slot {
        final Link link;
        final AtomicInteger sentToday = new AtomicInteger();
        LocalDate day;
        Slot(Link link) { this.link = link; }

        /** Takes one unit of today's allowance; false when the limit is already used up. */
        synchronized boolean reserve(LocalDate today) {
            if (!today.equals(day)) { day = today; sentToday.set(0); }
            int limit = link.dailyLimit();
            if (limit > 0 && sentToday.get() >= limit) return false;
            sentToday.incrementAndGet();
            return true;
        }

        synchronized void release() {
            sentToday.updateAndGet(n -> Math.max(0, n - 1));
        }
    }

    private final List<Slot> slots = new ArrayList<>();
    private final Clock clock;

    public FailoverEmailSender(List<Link> links) {
        this(links, Clock.systemUTC());
    }

    public FailoverEmailSender(List<Link> links, Clock clock) {
        if (links == null || links.isEmpty()) throw new IllegalArgumentException("an email chain needs at least one provider");
        links.forEach(l -> slots.add(new Slot(l)));
        this.clock = clock;
    }

    @Override
    public void send(EmailMessage message) {
        String lastFailure = "no provider available";
        int tried = 0;
        int permanent = 0;
        for (Slot slot : slots) {
            if (!reserve(slot)) continue;
            try {
                slot.link.sender().send(message);
                return;
            } catch (EmailDeliveryException e) {
                release(slot); // it did not go out, so it must not count against the day
                lastFailure = e.getMessage();
                tried++;
                if (e.permanent()) permanent++;
                log.warn("[tsk-email] {} failed, trying the next provider: {}", slot.link.sender().name(), e.getMessage());
            }
        }
        // Permanent only if every provider that tried refused it permanently (for example an address that does not exist).
        throw new EmailDeliveryException(name(), lastFailure, tried > 0 && permanent == tried);
    }

    private boolean reserve(Slot slot) {
        return slot.reserve(LocalDate.now(clock.withZone(ZoneOffset.UTC)));
    }

    private void release(Slot slot) {
        slot.release();
    }

    @Override
    public String name() {
        return "chain";
    }
}
