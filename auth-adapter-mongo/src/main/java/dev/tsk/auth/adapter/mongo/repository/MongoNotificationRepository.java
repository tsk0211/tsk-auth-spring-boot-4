package dev.tsk.auth.adapter.mongo.repository;

import dev.tsk.auth.adapter.mongo.entity.MongoAuthNotification;
import org.springframework.data.domain.Pageable;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface MongoNotificationRepository extends MongoRepository<MongoAuthNotification, String> {

    boolean existsByEventId(String eventId);

    List<MongoAuthNotification> findByUserIdOrderByCreatedAtDesc(String userId, Pageable pageable);

    List<MongoAuthNotification> findByUserIdAndReadOrderByCreatedAtDesc(String userId, boolean read, Pageable pageable);

    long countByUserIdAndReadFalse(String userId);

    List<MongoAuthNotification> findByUserIdIsNullOrderByCreatedAtDesc(Pageable pageable);
}
