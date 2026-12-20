package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class JpaRelationshipStoreTest extends RbacJpaTestSupport {

    private static final PrincipalRef ALICE = PrincipalRef.user("alice");
    private static final ResourceRef PROJECT_X = ResourceRef.of("project", "px");

    @Test
    void grantThenFindBySubjectAndResource() {
        JpaRelationshipStore store = new JpaRelationshipStore(em);

        inTransaction(() -> store.grant(ALICE, PROJECT_X, "ADMIN", "actor-admin"));

        Set<Relationship> found = store.findBySubjectAndResource(ALICE, PROJECT_X);
        assertThat(found).hasSize(1);
        Relationship r = found.iterator().next();
        assertThat(r.role()).isEqualTo("ADMIN");
        assertThat(r.subject()).isEqualTo(ALICE);
        assertThat(r.resource()).isEqualTo(PROJECT_X);
        assertThat(r.grantedBy()).isEqualTo("actor-admin");
    }

    @Test
    void findBySubjectAndResourceIsScoped_otherResourceNotReturned() {
        JpaRelationshipStore store = new JpaRelationshipStore(em);
        ResourceRef projectY = ResourceRef.of("project", "py");

        inTransaction(() -> store.grant(ALICE, PROJECT_X, "ADMIN", "actor-admin"));

        assertThat(store.findBySubjectAndResource(ALICE, projectY)).isEmpty();
    }

    @Test
    void findBySubjectReturnsAllRelationshipsAcrossResources() {
        JpaRelationshipStore store = new JpaRelationshipStore(em);
        ResourceRef projectY = ResourceRef.of("project", "py");

        inTransaction(() -> {
            store.grant(ALICE, PROJECT_X, "ADMIN", "actor-admin");
            store.grant(ALICE, projectY, "USER", "actor-admin");
        });

        assertThat(store.findBySubject(ALICE)).hasSize(2);
    }

    @Test
    void revokeRemovesTheRelationship() {
        JpaRelationshipStore store = new JpaRelationshipStore(em);
        Relationship[] granted = new Relationship[1];

        inTransaction(() -> granted[0] = store.grant(ALICE, PROJECT_X, "ADMIN", "actor-admin"));
        inTransaction(() -> store.revoke(granted[0].id()));

        assertThat(store.findBySubjectAndResource(ALICE, PROJECT_X)).isEmpty();
    }
}
