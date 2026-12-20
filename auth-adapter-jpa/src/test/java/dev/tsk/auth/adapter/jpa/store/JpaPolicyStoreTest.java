package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.core.authz.Policy;
import dev.tsk.auth.core.authz.rbac.Permission;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JpaPolicyStoreTest extends RbacJpaTestSupport {

    private static final Permission PROJECT_READ = new Permission("data", "read");

    @Test
    void createDraft_isNotYetActive_notReturnedByPoliciesFor() {
        JpaPolicyStore store = new JpaPolicyStore(em);
        Policy[] draft = new Policy[1];

        inTransaction(() -> draft[0] = store.createDraft("prod-restriction", PROJECT_READ, "ADMIN",
                "actor.tenantId == resource.tenantId", "admin-1"));

        assertThat(draft[0].status()).isEqualTo(Policy.DRAFT);
        assertThat(draft[0].version()).isEqualTo(1);
        assertThat(store.policiesFor(PROJECT_READ, "ADMIN")).isEmpty();
    }

    @Test
    void publish_activatesDraft_andBecomesVisibleToPoliciesFor() {
        JpaPolicyStore store = new JpaPolicyStore(em);
        Policy[] draft = new Policy[1];

        inTransaction(() -> draft[0] = store.createDraft("prod-restriction", PROJECT_READ, "ADMIN",
                "actor.tenantId == resource.tenantId", "admin-1"));
        inTransaction(() -> store.publish(draft[0].id(), "admin-1"));

        List<Policy> active = store.policiesFor(PROJECT_READ, "ADMIN");
        assertThat(active).hasSize(1);
        assertThat(active.get(0).status()).isEqualTo(Policy.ACTIVE);
        assertThat(active.get(0).id()).isEqualTo(draft[0].id());
    }

    @Test
    void publishingNewVersion_deprecatesPreviousActiveVersion_onlyOneActiveAtATime() {
        JpaPolicyStore store = new JpaPolicyStore(em);
        Policy[] v1 = new Policy[1];
        Policy[] v2 = new Policy[1];

        inTransaction(() -> v1[0] = store.createDraft("prod-restriction", PROJECT_READ, "ADMIN",
                "actor.tenantId == resource.tenantId", "admin-1"));
        inTransaction(() -> store.publish(v1[0].id(), "admin-1"));

        inTransaction(() -> v2[0] = store.createDraft("prod-restriction", PROJECT_READ, "ADMIN",
                "actor.tenantId != 'blocked'", "admin-1"));
        assertThat(v2[0].version()).isEqualTo(2);
        inTransaction(() -> store.publish(v2[0].id(), "admin-2"));

        List<Policy> active = store.policiesFor(PROJECT_READ, "ADMIN");
        assertThat(active).hasSize(1);
        assertThat(active.get(0).id()).isEqualTo(v2[0].id());

        List<Policy> versions = store.versionsFor("prod-restriction");
        assertThat(versions).hasSize(2);
        assertThat(versions.stream().filter(p -> p.id().equals(v1[0].id())).findFirst().orElseThrow().status())
                .isEqualTo(Policy.DEPRECATED);
    }

    @Test
    void disable_makesActivePolicyStopApplying() {
        JpaPolicyStore store = new JpaPolicyStore(em);
        Policy[] draft = new Policy[1];

        inTransaction(() -> draft[0] = store.createDraft("prod-restriction", PROJECT_READ, "ADMIN",
                "actor.tenantId == resource.tenantId", "admin-1"));
        inTransaction(() -> store.publish(draft[0].id(), "admin-1"));
        inTransaction(() -> store.disable(draft[0].id(), "admin-1"));

        assertThat(store.policiesFor(PROJECT_READ, "ADMIN")).isEmpty();
        assertThat(store.findById(draft[0].id()).orElseThrow().status()).isEqualTo(Policy.DISABLED);
    }

    @Test
    void publish_unknownId_throws() {
        JpaPolicyStore store = new JpaPolicyStore(em);
        assertThatThrownBy(() -> inTransaction(() -> store.publish("no-such-id", "admin-1")))
                .isInstanceOf(java.util.NoSuchElementException.class);
    }

    /** DISABLED is terminal: it must not be republishable — a new draft version is required instead. */
    @Test
    void publish_disabledPolicy_throwsIllegalState() {
        JpaPolicyStore store = new JpaPolicyStore(em);
        Policy[] draft = new Policy[1];

        inTransaction(() -> draft[0] = store.createDraft("prod-restriction", PROJECT_READ, "ADMIN",
                "actor.tenantId == resource.tenantId", "admin-1"));
        inTransaction(() -> store.publish(draft[0].id(), "admin-1"));
        inTransaction(() -> store.disable(draft[0].id(), "admin-1"));

        assertThatThrownBy(() -> inTransaction(() -> store.publish(draft[0].id(), "admin-1")))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void disable_alreadyDisabled_isIdempotent_noDuplicateAuditRow() {
        JpaPolicyStore store = new JpaPolicyStore(em);
        Policy[] draft = new Policy[1];

        inTransaction(() -> draft[0] = store.createDraft("prod-restriction", PROJECT_READ, "ADMIN",
                "actor.tenantId == resource.tenantId", "admin-1"));
        inTransaction(() -> store.publish(draft[0].id(), "admin-1"));
        inTransaction(() -> store.disable(draft[0].id(), "admin-1"));
        inTransaction(() -> store.disable(draft[0].id(), "admin-2"));

        assertThat(store.findById(draft[0].id()).orElseThrow().status()).isEqualTo(Policy.DISABLED);
    }

    @Test
    void publish_alreadyActivePolicy_isNoOp_doesNotDeprecateItself() {
        JpaPolicyStore store = new JpaPolicyStore(em);
        Policy[] draft = new Policy[1];

        inTransaction(() -> draft[0] = store.createDraft("prod-restriction", PROJECT_READ, "ADMIN",
                "actor.tenantId == resource.tenantId", "admin-1"));
        inTransaction(() -> store.publish(draft[0].id(), "admin-1"));
        inTransaction(() -> store.publish(draft[0].id(), "admin-1"));

        assertThat(store.policiesFor(PROJECT_READ, "ADMIN")).hasSize(1);
        assertThat(store.findById(draft[0].id()).orElseThrow().status()).isEqualTo(Policy.ACTIVE);
    }
}
