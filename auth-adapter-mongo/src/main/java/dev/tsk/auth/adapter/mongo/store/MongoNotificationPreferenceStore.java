package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoNotificationPreference;
import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.model.NotificationPreference;
import dev.tsk.auth.core.port.NotificationPreferenceStore;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Query;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

import static org.springframework.data.mongodb.core.query.Criteria.where;

public class MongoNotificationPreferenceStore implements NotificationPreferenceStore {

    private final MongoTemplate mongo;

    public MongoNotificationPreferenceStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public Optional<NotificationPreference> findByUserId(String userId) {
        return Optional.ofNullable(mongo.findById(userId, MongoNotificationPreference.class)).map(this::toDomain);
    }

    @Override
    public NotificationPreference save(NotificationPreference p) {
        Instant at = p.getUpdatedAt() != null ? p.getUpdatedAt() : Instant.now();
        // save() is replace-by-_id: the user's one preference document is created or overwritten atomically.
        return toDomain(mongo.save(new MongoNotificationPreference(
                p.getUserId(), p.getEmailMinSeverity().name(), at.truncatedTo(ChronoUnit.MILLIS))));
    }

    @Override
    public void deleteByUserId(String userId) {
        mongo.remove(Query.query(where("userId").is(userId)), MongoNotificationPreference.class);
    }

    private NotificationPreference toDomain(MongoNotificationPreference d) {
        EventSeverity level;
        try {
            level = EventSeverity.valueOf(d.emailMinSeverity());
        } catch (IllegalArgumentException | NullPointerException ex) {
            level = null;   // unreadable stored value reads as "no choice" — the policy then uses the default
        }
        return new NotificationPreference(d.userId(), level, d.updatedAt());
    }
}
