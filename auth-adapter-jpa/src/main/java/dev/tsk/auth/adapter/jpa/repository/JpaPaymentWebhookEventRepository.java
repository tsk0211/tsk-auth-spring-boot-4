package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaPaymentWebhookEvent;
import org.springframework.data.jpa.repository.JpaRepository;

public interface JpaPaymentWebhookEventRepository extends JpaRepository<JpaPaymentWebhookEvent, String> {
}
