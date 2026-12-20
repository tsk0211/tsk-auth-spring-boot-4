package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.NotificationPreference;

import java.util.Optional;

/** Port for per-user notification settings. Implemented by auth-adapter-jpa and auth-adapter-mongo. */
public interface NotificationPreferenceStore {

    /** Empty when the user has never changed the default. */
    Optional<NotificationPreference> findByUserId(String userId);

    /** Inserts or replaces the user's preference. */
    NotificationPreference save(NotificationPreference preference);

    void deleteByUserId(String userId);
}
