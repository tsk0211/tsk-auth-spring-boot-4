package dev.tsk.email.outbox;

import dev.tsk.email.outbox.testing.EmailOutboxStoreContract;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class InMemoryEmailOutboxStoreTest extends EmailOutboxStoreContract {

    @Override
    protected EmailOutboxStore newStore() {
        return new InMemoryEmailOutboxStore(100);
    }

    @Override
    protected boolean keepsSentEntries() {
        return false;
    }

    @Test
    void refusesWhenFullAndKeepsOnlyTheNewestDeadEntries() {
        InMemoryEmailOutboxStore small = new InMemoryEmailOutboxStore(2);
        OutboxEntry a = entry("a", T0), b = entry("b", T0), c = entry("c", T0);
        assertThat(small.add(a)).isTrue();
        assertThat(small.add(b)).isTrue();
        assertThat(small.add(c)).isFalse();

        for (OutboxEntry e : small.claimDue(T0, 10, LEASE)) small.markDead(e.id(), e.leaseUntil(), 1, "x", T0);
        assertThat(small.add(c)).isTrue();
        OutboxEntry claimed = small.claimDue(T0, 10, LEASE).get(0);
        small.markDead(claimed.id(), claimed.leaseUntil(), 1, "x", T0.plusSeconds(1));

        assertThat(small.findDead(10)).hasSize(2).extracting(OutboxEntry::id).contains(c.id());
        assertThat(small.activeCount()).isZero();
    }
}
