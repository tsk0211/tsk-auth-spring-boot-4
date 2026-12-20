package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaNotificationPreference;
import org.springframework.data.jpa.repository.JpaRepository;

public interface JpaNotificationPreferenceRepository extends JpaRepository<JpaNotificationPreference, String> {
}
