package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaEmailTemplate;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface JpaEmailTemplateRepository extends JpaRepository<JpaEmailTemplate, String> {

    Optional<JpaEmailTemplate> findFirstByTemplateKeyAndStatus(String templateKey, String status);

    List<JpaEmailTemplate> findByTemplateKeyOrderByVersionDesc(String templateKey);
}
