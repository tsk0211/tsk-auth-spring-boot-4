package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaLinkedIdentity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

public interface JpaLinkedIdentityRepository extends JpaRepository<JpaLinkedIdentity, JpaLinkedIdentity.Key> {

    List<JpaLinkedIdentity> findByUserIdOrderByLinkedAtAsc(String userId);

    @Transactional
    void deleteByUserId(String userId);
}
