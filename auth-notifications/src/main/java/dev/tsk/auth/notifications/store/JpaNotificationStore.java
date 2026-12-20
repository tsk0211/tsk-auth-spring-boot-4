package dev.tsk.auth.notifications.store;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.AuthNotification;
import dev.tsk.auth.core.port.NotificationPort;
import dev.tsk.auth.notifications.entity.JpaAuthNotification;
import dev.tsk.auth.notifications.repository.JpaNotificationRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.PageRequest;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public class JpaNotificationStore implements NotificationPort {

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }

    /** Runs the insert in its own transaction; null outside a Spring context (plain unit tests). */
    private TransactionTemplate requiresNew;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setTransactionManager(PlatformTransactionManager transactionManager) {
        TransactionTemplate t = new TransactionTemplate(transactionManager);
        t.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.requiresNew = t;
    }


    private static final Logger log = LoggerFactory.getLogger(JpaNotificationStore.class);

    private final JpaNotificationRepository repo;
    private final ObjectMapper              objectMapper;

    public JpaNotificationStore(JpaNotificationRepository repo, ObjectMapper objectMapper) {
        this.repo         = repo;
        this.objectMapper = objectMapper;
    }

    @Override
    @Transactional
    public void store(AuthNotification notification) {
        if (notification.getEventId() != null && repo.existsByEventId(notification.getEventId())) {
            log.debug("[tsk-auth/notifications] Duplicate eventId {} — skipping (idempotent)",
                    notification.getEventId());
            return;
        }
        // Delegate to a REQUIRES_NEW transaction so that a concurrent duplicate insert
        // (DataIntegrityViolationException from the unique index on event_id) is fully
        // contained in its own transaction and never taints the outer one.
        // Without this, catching DataIntegrityViolationException inside the outer
        // @Transactional leaves the JPA session in an invalid state and causes
        // UnexpectedRollbackException at commit time.
        saveInNewTransaction(toEntity(notification));
    }

    // Public as before, so existing callers keep working. A programmatic REQUIRES_NEW: an
    // @Transactional(REQUIRES_NEW) method called on `this` skips the Spring proxy, so it would silently join the
    // outer transaction instead.
    public void saveInNewTransaction(JpaAuthNotification entity) {
        try {
            if (requiresNew != null) {
                requiresNew.executeWithoutResult(status -> repo.save(entity));
            } else {
                repo.save(entity);
            }
        } catch (DataIntegrityViolationException e) {
            log.debug("[tsk-auth/notifications] Duplicate notification suppressed (concurrent insert): {}",
                    entity.getEventId());
        }
    }

    @Override
    @Transactional(readOnly = true)
    public List<AuthNotification> getUserNotifications(String userId, Boolean readFilter,
                                                       int limit, int offset) {
        PageRequest page = PageRequest.of(offset / Math.max(limit, 1), Math.max(limit, 1));
        List<JpaAuthNotification> rows = (readFilter == null)
                ? repo.findByUserId(userId, page)
                : repo.findByUserIdAndRead(userId, readFilter, page);
        return rows.stream().map(this::toDomain).collect(Collectors.toList());
    }

    @Override
    @Transactional(readOnly = true)
    public List<AuthNotification> getPlatformNotifications(int limit, int offset) {
        PageRequest page = PageRequest.of(offset / Math.max(limit, 1), Math.max(limit, 1));
        return repo.findPlatformNotifications(page)
                .stream().map(this::toDomain).collect(Collectors.toList());
    }

    @Override
    @Transactional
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
    @Transactional
    public int markAllAsRead(String userId) {
        return repo.markAllReadByUserId(userId);
    }

    @Override
    @Transactional(readOnly = true)
    public long countUnread(String userId) {
        return repo.countByUserIdAndReadFalse(userId);
    }

    // ── Mapping ───────────────────────────────────────────────────────────────────

    private JpaAuthNotification toEntity(AuthNotification n) {
        JpaAuthNotification e = new JpaAuthNotification();
        e.setId(n.getId() != null ? n.getId() : ids.generate(dev.tsk.auth.core.model.AuthNotification.class));
        e.setEventId(n.getEventId());
        e.setUserId(n.getUserId());
        e.setEventType(n.getEventType());
        e.setMessage(n.getMessage());
        e.setSeverity(n.getSeverity());
        e.setRead(n.isRead());
        e.setCreatedAt(n.getCreatedAt() != null ? n.getCreatedAt() : java.time.Instant.now());
        if (n.getMetadata() != null) {
            try { e.setMetadata(objectMapper.writeValueAsString(n.getMetadata())); }
            catch (Exception ex) { /* ignore serialization errors — metadata is informational */ }
        }
        return e;
    }

    @SuppressWarnings("unchecked")
    private AuthNotification toDomain(JpaAuthNotification e) {
        AuthNotification n = new AuthNotification();
        n.setId(e.getId());
        n.setEventId(e.getEventId());
        n.setUserId(e.getUserId());
        n.setEventType(e.getEventType());
        n.setMessage(e.getMessage());
        n.setSeverity(e.getSeverity());
        n.setRead(e.isRead());
        n.setCreatedAt(e.getCreatedAt());
        if (e.getMetadata() != null) {
            try { n.setMetadata(objectMapper.readValue(e.getMetadata(), Map.class)); }
            catch (Exception ex) { /* ignore — return without metadata */ }
        }
        return n;
    }
}
