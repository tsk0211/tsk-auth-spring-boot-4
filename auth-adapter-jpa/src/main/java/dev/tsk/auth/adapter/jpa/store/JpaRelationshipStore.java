package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import jakarta.persistence.EntityManager;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.sql.Timestamp;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * {@link RelationshipPort} backed by the module-owned {@code tsk_auth_relationship} table: the
 * ReBAC/Policy Assignment primitive, {@code subject -> role -> resource} with an ALLOW/DENY
 * {@code effect} and an ACTIVE/REVOKED {@code status}. Native SQL, matching the rest of this
 * adapter's RBAC-storage style.
 *
 * Every read query filters {@code status = 'ACTIVE'} — revoked assignments must never be returned,
 * enforced here at the query layer rather than trusted to callers. {@link #revoke} is a soft
 * transition (UPDATE, not DELETE), preserving assignment history for audit.
 */
public class JpaRelationshipStore implements RelationshipPort {

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }


    private final EntityManager em;

    public JpaRelationshipStore(EntityManager em) {
        this.em = em;
    }

    @Override
    @Transactional(readOnly = true)
    @SuppressWarnings("unchecked")
    public Set<Relationship> findBySubject(PrincipalRef subject) {
        List<Object[]> rows = em.createNativeQuery(
                "SELECT id, subject_type, subject_id, resource_type, resource_id, role, granted_at, granted_by, effect, status " +
                        "FROM tsk_auth_relationship WHERE subject_type = ?1 AND subject_id = ?2 AND status = 'ACTIVE'")
                .setParameter(1, subject.principalType())
                .setParameter(2, subject.principalId())
                .getResultList();
        return toRelationships(rows);
    }

    @Override
    @Transactional(readOnly = true)
    @SuppressWarnings("unchecked")
    public Set<Relationship> findBySubjectAndResource(PrincipalRef subject, ResourceRef resource) {
        List<Object[]> rows = em.createNativeQuery(
                "SELECT id, subject_type, subject_id, resource_type, resource_id, role, granted_at, granted_by, effect, status " +
                        "FROM tsk_auth_relationship " +
                        "WHERE subject_type = ?1 AND subject_id = ?2 AND resource_type = ?3 AND resource_id = ?4 AND status = 'ACTIVE' " +
                        "ORDER BY granted_at, id")
                .setParameter(1, subject.principalType())
                .setParameter(2, subject.principalId())
                .setParameter(3, resource.resourceType())
                .setParameter(4, resource.resourceId())
                .getResultList();
        return toRelationships(rows);
    }

    @Override
    @Transactional(readOnly = true)
    @SuppressWarnings("unchecked")
    public Set<Relationship> findByResourceAndRole(ResourceRef resource, String role) {
        List<Object[]> rows = em.createNativeQuery(
                "SELECT id, subject_type, subject_id, resource_type, resource_id, role, granted_at, granted_by, effect, status " +
                        "FROM tsk_auth_relationship WHERE resource_type = ?1 AND resource_id = ?2 AND role = ?3 AND status = 'ACTIVE'")
                .setParameter(1, resource.resourceType())
                .setParameter(2, resource.resourceId())
                .setParameter(3, role)
                .getResultList();
        return toRelationships(rows);
    }

    @Override
    @Transactional
    public Relationship grant(PrincipalRef subject, ResourceRef resource, String role, String grantedBy) {
        return grant(subject, resource, role, grantedBy, Relationship.EFFECT_ALLOW);
    }

    @Override
    @Transactional
    public Relationship grant(PrincipalRef subject, ResourceRef resource, String role, String grantedBy, String effect) {
        String id = ids.generator().generate(dev.tsk.auth.core.id.IdSpecs.RELATIONSHIP);
        Instant now = Instant.now();
        em.createNativeQuery(
                "INSERT INTO tsk_auth_relationship " +
                        "(id, subject_type, subject_id, resource_type, resource_id, role, granted_at, granted_by, effect, status) " +
                        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'ACTIVE')")
                .setParameter(1, id)
                .setParameter(2, subject.principalType())
                .setParameter(3, subject.principalId())
                .setParameter(4, resource.resourceType())
                .setParameter(5, resource.resourceId())
                .setParameter(6, role)
                .setParameter(7, Timestamp.from(now))
                .setParameter(8, grantedBy)
                .setParameter(9, effect)
                .executeUpdate();
        return new Relationship(id, subject, resource, role, now, grantedBy, effect, Relationship.STATUS_ACTIVE);
    }

    @Override
    @Transactional
    public void revoke(String relationshipId) {
        em.createNativeQuery(
                "UPDATE tsk_auth_relationship SET status = 'REVOKED' WHERE id = ?1 AND status = 'ACTIVE'")
                .setParameter(1, relationshipId)
                .executeUpdate();
    }

    private Set<Relationship> toRelationships(List<Object[]> rows) {
        Set<Relationship> out = new LinkedHashSet<>();
        for (Object[] row : rows) {
            out.add(new Relationship(
                    (String) row[0],
                    new PrincipalRef((String) row[1], (String) row[2]),
                    new ResourceRef((String) row[3], (String) row[4]),
                    (String) row[5],
                    toInstant(row[6]),
                    (String) row[7],
                    (String) row[8],
                    (String) row[9]));
        }
        return out;
    }

    /**
     * Reads the {@code granted_at} column out of a native-query row.
     *
     * The JDBC type a native query hands back for a {@code TIMESTAMP} column is Hibernate-version
     * dependent, so this cannot be a straight cast. Hibernate 6.x (Spring Boot 3.x, what upstream
     * AuthModule builds against) yields {@link Timestamp}; Hibernate 7.x (Spring Boot 4.x, what
     * this repo builds against) yields {@link LocalDateTime}. Casting to {@link Timestamp}
     * unconditionally is what made OwnerBootstrap throw ClassCastException on every boot after the
     * first — the first boot finds no rows, so the mapper never runs.
     *
     * {@code granted_at} is TIMESTAMP WITHOUT TIME ZONE holding UTC (writes go through
     * {@code Timestamp.from(Instant)}), so the zone-less variants are resolved against the same
     * system zone the driver used on the way in.
     */
    private static Instant toInstant(Object value) {
        return switch (value) {
            case Timestamp ts -> ts.toInstant();
            case LocalDateTime ldt -> ldt.atZone(ZoneId.systemDefault()).toInstant();
            case OffsetDateTime odt -> odt.toInstant();
            case Instant i -> i;
            case null -> null;
            default -> throw new IllegalStateException(
                    "Unsupported granted_at JDBC type: " + value.getClass().getName());
        };
    }
}
