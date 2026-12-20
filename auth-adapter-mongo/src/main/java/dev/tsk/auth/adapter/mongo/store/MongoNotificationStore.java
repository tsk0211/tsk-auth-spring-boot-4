package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoAuthNotification;
import dev.tsk.auth.adapter.mongo.repository.MongoNotificationRepository;
import dev.tsk.auth.core.model.AuthNotification;
import dev.tsk.auth.core.port.NotificationPort;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.springframework.data.mongodb.core.query.Criteria.where;

/**
 * Mongo counterpart to JpaNotificationStore. Same idempotency-on-eventId dedup pattern,
 * but without JPA's REQUIRES_NEW-transaction workaround — MongoDB has no equivalent to a
 * Hibernate session getting poisoned by a caught DataIntegrityViolationException, so a
 * plain try/catch around the insert is sufficient.
 */
public class MongoNotificationStore implements NotificationPort {

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }


    private static final Logger log = LoggerFactory.getLogger(MongoNotificationStore.class);

    private final MongoNotificationRepository repo;
    private final MongoTemplate mongoTemplate;

    public MongoNotificationStore(MongoNotificationRepository repo, MongoTemplate mongoTemplate) {
        this.repo = repo;
        this.mongoTemplate = mongoTemplate;
    }

    @Override
    public void store(AuthNotification notification) {
        if (notification.getEventId() != null && repo.existsByEventId(notification.getEventId())) {
            log.debug("[tsk-auth/notifications] Duplicate eventId {} — skipping (idempotent)",
                    notification.getEventId());
            return;
        }
        try {
            repo.save(toEntity(notification));
        } catch (DuplicateKeyException e) {
            log.debug("[tsk-auth/notifications] Duplicate notification suppressed (concurrent insert): {}",
                    notification.getEventId());
        }
    }

    @Override
    public List<AuthNotification> getUserNotifications(String userId, Boolean readFilter, int limit, int offset) {
        PageRequest page = PageRequest.of(offset / Math.max(limit, 1), Math.max(limit, 1));
        List<MongoAuthNotification> rows = (readFilter == null)
                ? repo.findByUserIdOrderByCreatedAtDesc(userId, page)
                : repo.findByUserIdAndReadOrderByCreatedAtDesc(userId, readFilter, page);
        return rows.stream().map(this::toDomain).collect(Collectors.toList());
    }

    @Override
    public List<AuthNotification> getPlatformNotifications(int limit, int offset) {
        PageRequest page = PageRequest.of(offset / Math.max(limit, 1), Math.max(limit, 1));
        return repo.findByUserIdIsNullOrderByCreatedAtDesc(page)
                .stream().map(this::toDomain).collect(Collectors.toList());
    }

    @Override
    public boolean markAsRead(String notificationId, String userId) {
        return repo.findById(notificationId)
                .filter(n -> userId.equals(n.getUserId()))
                .map(n -> {
                    n.setRead(true);
                    repo.save(n);
                    return true;
                })
                .orElse(false);
    }

    @Override
    public int markAllAsRead(String userId) {
        Query query = Query.query(where("userId").is(userId).and("read").is(false));
        Update update = Update.update("read", true);
        return (int) mongoTemplate.updateMulti(query, update, MongoAuthNotification.class).getModifiedCount();
    }

    @Override
    public long countUnread(String userId) {
        return repo.countByUserIdAndReadFalse(userId);
    }

    // ── Mapping ───────────────────────────────────────────────────────────────────

    private MongoAuthNotification toEntity(AuthNotification n) {
        MongoAuthNotification e = new MongoAuthNotification();
        e.setId(n.getId() != null ? n.getId() : ids.generate(dev.tsk.auth.core.model.AuthNotification.class));
        e.setEventId(n.getEventId());
        e.setUserId(n.getUserId());
        e.setEventType(n.getEventType());
        e.setMessage(n.getMessage());
        e.setSeverity(n.getSeverity());
        e.setMetadata(n.getMetadata());
        e.setRead(n.isRead());
        e.setCreatedAt(n.getCreatedAt() != null ? n.getCreatedAt() : Instant.now());
        return e;
    }

    private AuthNotification toDomain(MongoAuthNotification e) {
        AuthNotification n = new AuthNotification();
        n.setId(e.getId());
        n.setEventId(e.getEventId());
        n.setUserId(e.getUserId());
        n.setEventType(e.getEventType());
        n.setMessage(e.getMessage());
        n.setSeverity(e.getSeverity());
        n.setMetadata(e.getMetadata());
        n.setRead(e.isRead());
        n.setCreatedAt(e.getCreatedAt());
        return n;
    }
}
