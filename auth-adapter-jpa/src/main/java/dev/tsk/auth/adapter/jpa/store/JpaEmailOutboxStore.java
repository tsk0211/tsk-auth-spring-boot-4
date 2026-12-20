package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaEmailOutboxEntry;
import dev.tsk.auth.adapter.jpa.repository.JpaEmailOutboxRepository;
import dev.tsk.email.outbox.BounceType;
import dev.tsk.email.outbox.EmailOutboxStore;
import dev.tsk.email.outbox.OutboxEntry;
import dev.tsk.email.outbox.OutboxStatus;
import org.springframework.data.domain.PageRequest;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;

/** The email outbox in the application's database ({@code tsk.email.outbox.store=jpa}). */
public class JpaEmailOutboxStore implements EmailOutboxStore {

    private final JpaEmailOutboxRepository repo;

    public JpaEmailOutboxStore(JpaEmailOutboxRepository repo) {
        this.repo = repo;
    }

    @Override
    @Transactional
    public boolean add(OutboxEntry e) {
        JpaEmailOutboxEntry row = new JpaEmailOutboxEntry();
        row.setId(e.id());
        row.setStatus(e.status().name());
        row.setPayload(e.payload());
        row.setMessageType(e.type());
        row.setSubject(e.subject());
        row.setMaskedRecipient(e.maskedRecipient());
        row.setAttempts(e.attempts());
        row.setNextAttemptAt(e.nextAttemptAt());
        row.setLeaseUntil(e.leaseUntil());
        row.setLastError(OutboxEntry.clip(e.lastError()));
        row.setBounceType(e.bounceType() == null ? null : e.bounceType().name());
        row.setBounceReason(OutboxEntry.clip(e.bounceReason()));
        row.setCreatedAt(e.createdAt());
        row.setUpdatedAt(e.updatedAt());
        repo.save(row);
        return true;
    }

    @Override
    @Transactional
    public List<OutboxEntry> claimDue(Instant now, int limit, Duration lease) {
        Instant until = now.plus(lease);
        List<String> claimed = new ArrayList<>();
        for (String id : repo.findDueIds(now, PageRequest.of(0, limit))) {
            if (repo.claim(id, now, until) == 1) claimed.add(id);
        }
        if (claimed.isEmpty()) return List.of();
        return repo.findAllById(claimed).stream()
                .map(JpaEmailOutboxStore::toEntry)
                .sorted(Comparator.comparingInt(e -> claimed.indexOf(e.id())))
                .toList();
    }

    @Override
    @Transactional
    public boolean markSent(String id, Instant leaseUntil, Instant now) {
        return repo.markSent(id, leaseUntil, now) == 1;
    }

    @Override
    @Transactional
    public boolean markRetry(String id, Instant leaseUntil, int attempts, Instant nextAttemptAt, String error, Instant now) {
        return repo.markRetry(id, leaseUntil, attempts, nextAttemptAt, OutboxEntry.clip(error), now) == 1;
    }

    @Override
    @Transactional
    public boolean markDead(String id, Instant leaseUntil, int attempts, String error, Instant now) {
        return repo.markDead(id, leaseUntil, attempts, OutboxEntry.clip(error), now) == 1;
    }

    @Override
    @Transactional
    public boolean recordBounce(String id, BounceType type, String reason, Instant now) {
        if (repo.recordBounce(id, type.name(), OutboxEntry.clip(reason), now) == 0) return false;
        if (type == BounceType.HARD) repo.stopUnsent(id, "bounce:" + type, now);
        return true;
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<OutboxEntry> find(String id) {
        return repo.findById(id).map(JpaEmailOutboxStore::toEntry);
    }

    @Override
    @Transactional(readOnly = true)
    public List<OutboxEntry> findDead(int limit) {
        return repo.findDead(PageRequest.of(0, limit)).stream().map(JpaEmailOutboxStore::toEntry).toList();
    }

    @Override
    @Transactional
    public boolean requeue(String id, Instant now) {
        return repo.requeue(id, now) == 1;
    }

    @Override
    @Transactional
    public long purgeFinishedBefore(Instant cutoff) {
        return repo.purgeFinishedBefore(cutoff);
    }

    @Override
    public long countWaiting() {
        return repo.countWaiting();
    }

    static OutboxEntry toEntry(JpaEmailOutboxEntry r) {
        return new OutboxEntry(r.getId(), OutboxStatus.valueOf(r.getStatus()), r.getPayload(), r.getMessageType(),
                r.getSubject(), r.getMaskedRecipient(), r.getAttempts(), r.getNextAttemptAt(), r.getLeaseUntil(),
                r.getLastError(), r.getBounceType() == null ? null : BounceType.valueOf(r.getBounceType()),
                r.getBounceReason(), r.getCreatedAt(), r.getUpdatedAt());
    }
}
