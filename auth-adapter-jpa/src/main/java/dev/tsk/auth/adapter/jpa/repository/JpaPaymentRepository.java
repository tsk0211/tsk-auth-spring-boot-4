package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaPaymentRecord;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

/** Payments of tsk-payments. Changes go through the entity's version, so they are conditional. */
public interface JpaPaymentRepository extends JpaRepository<JpaPaymentRecord, String> {

    Optional<JpaPaymentRecord> findByProviderAndProviderOrderId(String provider, String providerOrderId);

    Optional<JpaPaymentRecord> findFirstByProviderAndProviderPaymentId(String provider, String providerPaymentId);

    List<JpaPaymentRecord> findByBuyerIdOrderByCreatedAtDesc(String buyerId, Pageable page);

    @Query("SELECT COUNT(p) FROM JpaPaymentRecord p WHERE p.buyerId = :buyerId AND p.status IN :statuses "
            + "AND (p.expiresAt IS NULL OR p.expiresAt > :now)")
    long countOpen(@Param("buyerId") String buyerId, @Param("statuses") Collection<String> statuses, @Param("now") Instant now);

    List<JpaPaymentRecord> findByStatusInAndExpiresAtLessThanEqualOrderByExpiresAtAsc(Collection<String> statuses, Instant now,
                                                                                      Pageable page);

    List<JpaPaymentRecord> findByStatusAndGrantedFalseOrderByUpdatedAtAsc(String status, Pageable page);

    List<JpaPaymentRecord> findByStatusOrderByUpdatedAtDesc(String status, Pageable page);
}
