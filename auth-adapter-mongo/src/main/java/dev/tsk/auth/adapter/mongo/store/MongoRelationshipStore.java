package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoRelationship;
import dev.tsk.auth.adapter.mongo.entity.MongoRole;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.springframework.data.mongodb.core.query.Criteria.where;

/**
 * {@link RelationshipPort} backed by the module-owned {@code tsk_auth_relationship} collection:
 * the ReBAC/Policy Assignment primitive, {@code subject -> role -> resource} with an ALLOW/DENY
 * {@code effect} and an ACTIVE/REVOKED {@code status}.
 *
 * Every read query filters {@code status = ACTIVE} — revoked assignments must never be returned,
 * enforced here at the query layer rather than trusted to callers. {@link #revoke} is a soft
 * transition (update, not delete), preserving assignment history for audit.
 *
 * The JPA schema has a foreign key from the relationship's role to tsk_auth_role; Mongo has none,
 * so {@link #grant} checks the role exists and throws IllegalArgumentException if it doesn't.
 */
public class MongoRelationshipStore implements RelationshipPort {

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }


    private final MongoTemplate mongo;

    public MongoRelationshipStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public Set<Relationship> findBySubject(PrincipalRef subject) {
        Query q = Query.query(where("subjectType").is(subject.principalType())
                .and("subjectId").is(subject.principalId())
                .and("status").is(Relationship.STATUS_ACTIVE));
        return toRelationships(mongo.find(q, MongoRelationship.class));
    }

    @Override
    public Set<Relationship> findBySubjectAndResource(PrincipalRef subject, ResourceRef resource) {
        Query q = Query.query(where("subjectType").is(subject.principalType())
                .and("subjectId").is(subject.principalId())
                .and("resourceType").is(resource.resourceType())
                .and("resourceId").is(resource.resourceId())
                .and("status").is(Relationship.STATUS_ACTIVE))
                .with(Sort.by("grantedAt", "id"));
        return toRelationships(mongo.find(q, MongoRelationship.class));
    }

    @Override
    public Set<Relationship> findByResourceAndRole(ResourceRef resource, String role) {
        Query q = Query.query(where("resourceType").is(resource.resourceType())
                .and("resourceId").is(resource.resourceId())
                .and("role").is(role)
                .and("status").is(Relationship.STATUS_ACTIVE));
        return toRelationships(mongo.find(q, MongoRelationship.class));
    }

    @Override
    public Relationship grant(PrincipalRef subject, ResourceRef resource, String role, String grantedBy) {
        return grant(subject, resource, role, grantedBy, Relationship.EFFECT_ALLOW);
    }

    @Override
    public Relationship grant(PrincipalRef subject, ResourceRef resource, String role, String grantedBy, String effect) {
        if (!mongo.exists(Query.query(where("name").is(role)), MongoRole.class)) {
            throw new IllegalArgumentException("Unknown role: " + role);
        }
        String id = ids.generator().generate(dev.tsk.auth.core.id.IdSpecs.RELATIONSHIP);
        // Mongo stores dates at millisecond precision; truncate so what we return equals what a read returns.
        Instant now = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        Relationship relationship = new Relationship(
                id, subject, resource, role, now, grantedBy, effect, Relationship.STATUS_ACTIVE);
        mongo.insert(new MongoRelationship(id, subject.principalType(), subject.principalId(),
                resource.resourceType(), resource.resourceId(), role, now, grantedBy,
                relationship.effect(), relationship.status()));
        return relationship;
    }

    @Override
    public void revoke(String relationshipId) {
        mongo.updateFirst(
                Query.query(where("id").is(relationshipId).and("status").is(Relationship.STATUS_ACTIVE)),
                Update.update("status", Relationship.STATUS_REVOKED), MongoRelationship.class);
    }

    private static Set<Relationship> toRelationships(List<MongoRelationship> docs) {
        Set<Relationship> out = new LinkedHashSet<>();
        for (MongoRelationship d : docs) {
            out.add(new Relationship(d.id(),
                    new PrincipalRef(d.subjectType(), d.subjectId()),
                    new ResourceRef(d.resourceType(), d.resourceId()),
                    d.role(), d.grantedAt(), d.grantedBy(), d.effect(), d.status()));
        }
        return out;
    }
}
