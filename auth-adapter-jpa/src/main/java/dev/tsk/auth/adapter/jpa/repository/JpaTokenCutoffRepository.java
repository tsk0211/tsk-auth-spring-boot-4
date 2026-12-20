package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaTokenCutoff;
import org.springframework.data.jpa.repository.JpaRepository;

public interface JpaTokenCutoffRepository extends JpaRepository<JpaTokenCutoff, String> {
}
