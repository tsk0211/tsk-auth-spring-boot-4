package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.core.authz.Policy;
import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.rbac.Permission;
import jakarta.persistence.EntityManager;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.UUID;

/**
 * {@link PolicyPort} backed by the module-owned {@code tsk_auth_policy} table: ABAC condition
 * expressions attached to a (permission, role) pair, versioned with a DRAFT/ACTIVE/DEPRECATED/
 * DISABLED lifecycle (see V10 migration). Native SQL, matching the rest of this adapter's
 * RBAC-storage style. One row = one condition expression = one {@link Policy} (no further
 * normalization of multi-condition policies).
 */
public class JpaPolicyStore implements PolicyPort {

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }


    private final EntityManager em;

    public JpaPolicyStore(EntityManager em) {
        this.em = em;
    }

    @Override
    @Transactional(readOnly = true)
    @SuppressWarnings("unchecked")
    public List<Policy> policiesFor(Permission permission, String role) {
        List<Object[]> rows = em.createNativeQuery(
                "SELECT id, policy_key, version, status, role, condition_expr FROM tsk_auth_policy " +
                        "WHERE resource = ?1 AND action = ?2 AND (role IS NULL OR role = ?3) AND status = 'ACTIVE'")
                .setParameter(1, permission.resource())
                .setParameter(2, permission.action())
                .setParameter(3, role)
                .getResultList();

        List<Policy> policies = new ArrayList<>();
        for (Object[] row : rows) {
            policies.add(toPolicy(row, permission));
        }
        return policies;
    }

    @Override
    @Transactional
    public Policy createDraft(String policyKey, Permission permission, String role,
                               String conditionExpression, String createdBy) {
        String key = (policyKey == null || policyKey.isBlank()) ? ids.generator().generate(dev.tsk.auth.core.id.IdSpecs.POLICY_KEY) : policyKey;
        Object maxVersion = em.createNativeQuery(
                "SELECT MAX(version) FROM tsk_auth_policy WHERE policy_key = ?1")
                .setParameter(1, key)
                .getSingleResult();
        int nextVersion = (maxVersion == null) ? 1 : ((Number) maxVersion).intValue() + 1;

        String id = ids.generator().generate(dev.tsk.auth.core.id.IdSpecs.POLICY);
        Instant now = Instant.now();
        em.createNativeQuery(
                "INSERT INTO tsk_auth_policy " +
                        "(id, policy_key, version, status, resource, action, role, condition_expr, created_at) " +
                        "VALUES (?1, ?2, ?3, 'DRAFT', ?4, ?5, ?6, ?7, ?8)")
                .setParameter(1, id)
                .setParameter(2, key)
                .setParameter(3, nextVersion)
                .setParameter(4, permission.resource())
                .setParameter(5, permission.action())
                .setParameter(6, role)
                .setParameter(7, conditionExpression)
                .setParameter(8, Timestamp.from(now))
                .executeUpdate();

        return new Policy(id, key, nextVersion, Policy.DRAFT, permission, role, List.of(conditionExpression));
    }

    @Override
    @Transactional(readOnly = true)
    @SuppressWarnings("unchecked")
    public Optional<Policy> findById(String id) {
        List<Object[]> rows = em.createNativeQuery(
                "SELECT id, policy_key, version, status, role, condition_expr, resource, action " +
                        "FROM tsk_auth_policy WHERE id = ?1")
                .setParameter(1, id)
                .getResultList();
        if (rows.isEmpty()) {
            return Optional.empty();
        }
        Object[] row = rows.get(0);
        Permission permission = new Permission((String) row[6], (String) row[7]);
        return Optional.of(toPolicy(new Object[]{row[0], row[1], row[2], row[3], row[4], row[5]}, permission));
    }

    @Override
    @Transactional(readOnly = true)
    @SuppressWarnings("unchecked")
    public List<Policy> versionsFor(String policyKey) {
        List<Object[]> rows = em.createNativeQuery(
                "SELECT id, policy_key, version, status, role, condition_expr, resource, action " +
                        "FROM tsk_auth_policy WHERE policy_key = ?1 ORDER BY version")
                .setParameter(1, policyKey)
                .getResultList();
        List<Policy> out = new ArrayList<>();
        for (Object[] row : rows) {
            Permission permission = new Permission((String) row[6], (String) row[7]);
            out.add(toPolicy(new Object[]{row[0], row[1], row[2], row[3], row[4], row[5]}, permission));
        }
        return out;
    }

    @Override
    @Transactional
    public Policy publish(String id, String activatedBy) {
        Policy target = findById(id).orElseThrow(() -> new NoSuchElementException("No policy with id " + id));
        String previousStatus = target.status();
        if (Policy.DISABLED.equals(previousStatus)) {
            throw new IllegalStateException(
                    "Cannot publish policy " + id + ": DISABLED is a terminal status — create a new draft version instead");
        }
        if (Policy.ACTIVE.equals(previousStatus)) {
            // Already active — nothing to deprecate/transition; avoid a spurious self-referential
            // audit row (from_status=ACTIVE, to_status=ACTIVE) on a redundant publish call.
            return target;
        }
        Instant now = Instant.now();

        // Deprecate whichever version of this policy_key was previously ACTIVE (excluding this
        // row, in case it's somehow already ACTIVE and being re-published) — audited individually
        // below, so collect their ids first rather than blind-updating without a trace.
        List<String> deprecatedIds = em.createNativeQuery(
                "SELECT id FROM tsk_auth_policy WHERE policy_key = ?1 AND status = 'ACTIVE' AND id <> ?2")
                .setParameter(1, target.policyKey())
                .setParameter(2, id)
                .getResultList();
        for (Object deprecatedId : deprecatedIds) {
            em.createNativeQuery("UPDATE tsk_auth_policy SET status = 'DEPRECATED' WHERE id = ?1")
                    .setParameter(1, deprecatedId)
                    .executeUpdate();
            insertAudit((String) deprecatedId, target.policyKey(), Policy.ACTIVE, Policy.DEPRECATED, activatedBy, now);
        }

        em.createNativeQuery(
                "UPDATE tsk_auth_policy SET status = 'ACTIVE', activated_at = ?1, activated_by = ?2 WHERE id = ?3")
                .setParameter(1, Timestamp.from(now))
                .setParameter(2, activatedBy)
                .setParameter(3, id)
                .executeUpdate();
        insertAudit(id, target.policyKey(), previousStatus, Policy.ACTIVE, activatedBy, now);

        return findById(id).orElseThrow();
    }

    @Override
    @Transactional
    public Policy disable(String id, String disabledBy) {
        Policy target = findById(id).orElseThrow(() -> new NoSuchElementException("No policy with id " + id));
        if (Policy.DISABLED.equals(target.status())) {
            return target;
        }
        em.createNativeQuery("UPDATE tsk_auth_policy SET status = 'DISABLED' WHERE id = ?1")
                .setParameter(1, id)
                .executeUpdate();
        insertAudit(id, target.policyKey(), target.status(), Policy.DISABLED, disabledBy, Instant.now());
        return findById(id).orElseThrow();
    }

    private void insertAudit(String policyId, String policyKey, String fromStatus, String toStatus, String changedBy, Instant when) {
        em.createNativeQuery(
                "INSERT INTO tsk_auth_policy_version_audit (id, policy_id, policy_key, from_status, to_status, changed_at, changed_by) " +
                        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")
                .setParameter(1, ids.generator().generate(dev.tsk.auth.core.id.IdSpecs.POLICY_AUDIT))
                .setParameter(2, policyId)
                .setParameter(3, policyKey)
                .setParameter(4, fromStatus)
                .setParameter(5, toStatus)
                .setParameter(6, Timestamp.from(when))
                .setParameter(7, changedBy)
                .executeUpdate();
    }

    /** row = [id, policy_key, version, status, role, condition_expr] */
    private Policy toPolicy(Object[] row, Permission permission) {
        String id = (String) row[0];
        String policyKey = (String) row[1];
        int version = ((Number) row[2]).intValue();
        String status = (String) row[3];
        String role = (String) row[4];
        String expr = (String) row[5];
        return new Policy(id, policyKey, version, status, permission, role, List.of(expr));
    }
}
