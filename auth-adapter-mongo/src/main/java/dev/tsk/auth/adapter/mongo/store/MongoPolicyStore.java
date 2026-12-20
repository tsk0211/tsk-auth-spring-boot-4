package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoPermission;
import dev.tsk.auth.adapter.mongo.entity.MongoPolicy;
import dev.tsk.auth.adapter.mongo.entity.MongoPolicyAudit;
import dev.tsk.auth.adapter.mongo.entity.MongoRole;
import dev.tsk.auth.core.authz.Policy;
import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.rbac.Permission;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.UUID;

import static org.springframework.data.mongodb.core.query.Criteria.where;

/**
 * {@link PolicyPort} backed by the module-owned {@code tsk_auth_policy} collection: ABAC condition
 * expressions attached to a (permission, role) pair, versioned with a DRAFT/ACTIVE/DEPRECATED/
 * DISABLED lifecycle. One document = one condition expression = one {@link Policy}.
 *
 * Differences from the JPA store, both because Mongo has no multi-statement transaction without a
 * replica set:
 *  - {@link #publish} is not atomic. It deprecates the previously ACTIVE version <i>before</i>
 *    activating the new one, so a crash in between leaves the policy key with no ACTIVE version
 *    (the engine then simply doesn't apply that condition's rule set — republish to recover),
 *    never two.
 *  - Version numbers are protected by a unique (policyKey, version) index; {@link #createDraft}
 *    retries on a collision rather than silently creating two "version 3" rows.
 *
 * The JPA schema's foreign keys (permission, role) are enforced in {@link #createDraft}, which
 * throws IllegalArgumentException for an undefined permission or role.
 */
public class MongoPolicyStore implements PolicyPort {

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }


    private static final int MAX_VERSION_RETRIES = 5;

    private final MongoTemplate mongo;

    public MongoPolicyStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public List<Policy> policiesFor(Permission permission, String role) {
        Query q = Query.query(where("resource").is(permission.resource())
                .and("action").is(permission.action())
                .and("status").is(Policy.ACTIVE)
                // role-specific policies plus role-agnostic ones (null/absent role)
                .andOperator(new Criteria().orOperator(where("role").is(null), where("role").is(role))));
        return mongo.find(q, MongoPolicy.class).stream().map(MongoPolicyStore::toPolicy).toList();
    }

    @Override
    public Policy createDraft(String policyKey, Permission permission, String role,
                              String conditionExpression, String createdBy) {
        if (!mongo.exists(Query.query(where("resource").is(permission.resource())
                .and("action").is(permission.action())), MongoPermission.class)) {
            throw new IllegalArgumentException("Unknown permission: " + permission);
        }
        if (role != null && !mongo.exists(Query.query(where("name").is(role)), MongoRole.class)) {
            throw new IllegalArgumentException("Unknown role: " + role);
        }
        String key = (policyKey == null || policyKey.isBlank()) ? ids.generator().generate(dev.tsk.auth.core.id.IdSpecs.POLICY_KEY) : policyKey;

        for (int attempt = 0; ; attempt++) {
            int nextVersion = versionsFor(key).stream().mapToInt(Policy::version).max().orElse(0) + 1;
            String id = ids.generator().generate(dev.tsk.auth.core.id.IdSpecs.POLICY);
            try {
                mongo.insert(new MongoPolicy(id, key, nextVersion, Policy.DRAFT,
                        permission.resource(), permission.action(), role, conditionExpression,
                        now(), null, null));
                return new Policy(id, key, nextVersion, Policy.DRAFT, permission, role, List.of(conditionExpression));
            } catch (DuplicateKeyException e) {
                if (attempt >= MAX_VERSION_RETRIES) throw e;
            }
        }
    }

    @Override
    public Optional<Policy> findById(String id) {
        return Optional.ofNullable(mongo.findById(id, MongoPolicy.class)).map(MongoPolicyStore::toPolicy);
    }

    @Override
    public List<Policy> versionsFor(String policyKey) {
        return mongo.find(Query.query(where("policyKey").is(policyKey)).with(Sort.by("version")), MongoPolicy.class)
                .stream().map(MongoPolicyStore::toPolicy).toList();
    }

    @Override
    public Policy publish(String id, String activatedBy) {
        Policy target = findById(id).orElseThrow(() -> new NoSuchElementException("No policy with id " + id));
        String previousStatus = target.status();
        if (Policy.DISABLED.equals(previousStatus)) {
            throw new IllegalStateException(
                    "Cannot publish policy " + id + ": DISABLED is a terminal status — create a new draft version instead");
        }
        if (Policy.ACTIVE.equals(previousStatus)) {
            // Already active — avoid a spurious ACTIVE->ACTIVE audit row on a redundant publish.
            return target;
        }
        Instant now = now();

        // Deprecate whichever other version of this key is ACTIVE first (each one audited).
        List<MongoPolicy> previouslyActive = mongo.find(
                Query.query(where("policyKey").is(target.policyKey())
                        .and("status").is(Policy.ACTIVE).and("id").ne(id)), MongoPolicy.class);
        for (MongoPolicy old : previouslyActive) {
            mongo.updateFirst(Query.query(where("id").is(old.id())),
                    Update.update("status", Policy.DEPRECATED), MongoPolicy.class);
            audit(old.id(), target.policyKey(), Policy.ACTIVE, Policy.DEPRECATED, activatedBy, now);
        }

        mongo.updateFirst(Query.query(where("id").is(id)),
                new Update().set("status", Policy.ACTIVE).set("activatedAt", now).set("activatedBy", activatedBy),
                MongoPolicy.class);
        audit(id, target.policyKey(), previousStatus, Policy.ACTIVE, activatedBy, now);

        return findById(id).orElseThrow();
    }

    @Override
    public Policy disable(String id, String disabledBy) {
        Policy target = findById(id).orElseThrow(() -> new NoSuchElementException("No policy with id " + id));
        if (Policy.DISABLED.equals(target.status())) {
            return target;
        }
        mongo.updateFirst(Query.query(where("id").is(id)),
                Update.update("status", Policy.DISABLED), MongoPolicy.class);
        audit(id, target.policyKey(), target.status(), Policy.DISABLED, disabledBy, now());
        return findById(id).orElseThrow();
    }

    private void audit(String policyId, String policyKey, String from, String to, String by, Instant when) {
        mongo.insert(new MongoPolicyAudit(ids.generator().generate(dev.tsk.auth.core.id.IdSpecs.POLICY_AUDIT), policyId, policyKey, from, to, when, by));
    }

    private static Instant now() {
        return Instant.now().truncatedTo(ChronoUnit.MILLIS);
    }

    private static Policy toPolicy(MongoPolicy d) {
        return new Policy(d.id(), d.policyKey(), d.version(), d.status(),
                new Permission(d.resource(), d.action()), d.role(), List.of(d.conditionExpr()));
    }
}
