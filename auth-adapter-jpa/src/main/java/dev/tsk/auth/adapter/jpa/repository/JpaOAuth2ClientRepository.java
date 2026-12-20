package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaOAuth2Client;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface JpaOAuth2ClientRepository extends JpaRepository<JpaOAuth2Client, String> {
    Optional<JpaOAuth2Client> findByClientId(String clientId);

    @Modifying
    @Query("UPDATE JpaOAuth2Client c SET c.active = false WHERE c.clientId = :clientId")
    void deactivateByClientId(@Param("clientId") String clientId);
}
