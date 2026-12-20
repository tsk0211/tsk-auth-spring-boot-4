package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaNotificationPreference;
import dev.tsk.auth.adapter.jpa.repository.JpaNotificationPreferenceRepository;
import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.model.NotificationPreference;
import dev.tsk.auth.core.port.NotificationPreferenceStore;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

public class JpaNotificationPreferenceStore implements NotificationPreferenceStore {

    private final JpaNotificationPreferenceRepository repo;

    public JpaNotificationPreferenceStore(JpaNotificationPreferenceRepository repo) {
        this.repo = repo;
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<NotificationPreference> findByUserId(String userId) {
        return repo.findById(userId).map(this::toDomain);
    }

    @Override
    @Transactional
    public NotificationPreference save(NotificationPreference p) {
        JpaNotificationPreference e = new JpaNotificationPreference();
        e.setUserId(p.getUserId());
        e.setEmailMinSeverity(p.getEmailMinSeverity().name());
        e.setUpdatedAt(p.getUpdatedAt() != null ? p.getUpdatedAt() : Instant.now().truncatedTo(ChronoUnit.MILLIS));
        return toDomain(repo.save(e));
    }

    @Override
    @Transactional
    public void deleteByUserId(String userId) {
        repo.findById(userId).ifPresent(repo::delete);
    }

    private NotificationPreference toDomain(JpaNotificationPreference e) {
        EventSeverity level;
        try {
            level = EventSeverity.valueOf(e.getEmailMinSeverity());
        } catch (IllegalArgumentException ex) {
            level = null;   // an unreadable stored value reads as "no choice" — the policy then uses the default
        }
        return new NotificationPreference(e.getUserId(), level, e.getUpdatedAt());
    }
}
