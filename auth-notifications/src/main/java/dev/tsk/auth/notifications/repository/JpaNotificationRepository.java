package dev.tsk.auth.notifications.repository;

import dev.tsk.auth.notifications.entity.JpaAuthNotification;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface JpaNotificationRepository extends JpaRepository<JpaAuthNotification, String> {

    boolean existsByEventId(String eventId);

    // ── User notifications ────────────────────────────────────────────────────────

    @Query("SELECT n FROM JpaAuthNotification n WHERE n.userId = :userId " +
           "ORDER BY n.createdAt DESC")
    List<JpaAuthNotification> findByUserId(@Param("userId") String userId, Pageable pageable);

    @Query("SELECT n FROM JpaAuthNotification n WHERE n.userId = :userId AND n.read = :read " +
           "ORDER BY n.createdAt DESC")
    List<JpaAuthNotification> findByUserIdAndRead(@Param("userId") String userId,
                                                  @Param("read") boolean read, Pageable pageable);

    long countByUserIdAndReadFalse(String userId);

    @Modifying
    @Query("UPDATE JpaAuthNotification n SET n.read = true WHERE n.userId = :userId AND n.read = false")
    int markAllReadByUserId(@Param("userId") String userId);

    // ── Platform notifications (userId IS NULL) ───────────────────────────────────

    @Query("SELECT n FROM JpaAuthNotification n WHERE n.userId IS NULL ORDER BY n.createdAt DESC")
    List<JpaAuthNotification> findPlatformNotifications(Pageable pageable);
}
