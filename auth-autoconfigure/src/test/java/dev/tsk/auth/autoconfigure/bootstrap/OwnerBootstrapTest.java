package dev.tsk.auth.autoconfigure.bootstrap;

import dev.tsk.auth.autoconfigure.AuthProperties;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.user.UserType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;

import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** On start-up there is exactly one owner: created from the settings, kept if it matches, and never silently replaced. */
class OwnerBootstrapTest {

    private final UserStore users = mock(UserStore.class);
    private final CredentialStore credentials = mock(CredentialStore.class);
    private final RelationshipPort relationships = mock(RelationshipPort.class);
    private final AuthProperties props = new AuthProperties();
    private OwnerBootstrap bootstrap;

    @BeforeEach
    @SuppressWarnings("deprecation")
    void setUp() {
        props.getBootstrap().getOwner().setEmail(" Owner@Example.com ");
        props.getBootstrap().getOwner().setPassword("Str0ng-pass!");
        when(users.create(any())).thenAnswer(i -> i.getArgument(0));
        bootstrap = new OwnerBootstrap(users, credentials, relationships, IdAssigner.withDefaults(), new UserType(BaseUser.class),
                props, NoOpPasswordEncoder.getInstance());
    }

    private static Relationship owner(String userId, String effect, String status) {
        return new Relationship("RL1", PrincipalRef.user(userId), ResourceRef.global(), "OWNER", null, null, effect, status);
    }

    @Test
    void withNoOwnerOneIsCreatedVerifiedWithItsPasswordAndTheOwnerRole() {
        when(relationships.findByResourceAndRole(ResourceRef.global(), "OWNER"))
                .thenReturn(Set.of(owner("old", "ALLOW", "REVOKED"), owner("old", "DENY", null)));

        bootstrap.run(null);

        ArgumentCaptor<BaseUser> user = ArgumentCaptor.forClass(BaseUser.class);
        verify(users).create(user.capture());
        assertThat(user.getValue().getEmail()).isEqualTo("owner@example.com");
        assertThat(user.getValue().isEmailVerified()).isTrue();
        assertThat(user.getValue().isActive()).isTrue();
        ArgumentCaptor<UserCredential> cred = ArgumentCaptor.forClass(UserCredential.class);
        verify(credentials).save(cred.capture());
        assertThat(cred.getValue().getPasswordHash()).isEqualTo("Str0ng-pass!");
        verify(relationships).grant(PrincipalRef.user(user.getValue().getId()), ResourceRef.global(), "OWNER", "owner-bootstrap");
    }

    @Test
    void theSameOwnerIsLeftAlone() {
        BaseUser existing = new BaseUser();
        existing.setId("US1");
        existing.setEmail("owner@example.com");
        when(relationships.findByResourceAndRole(ResourceRef.global(), "OWNER")).thenReturn(Set.of(owner("US1", null, null)));
        when(users.findById("US1")).thenReturn(Optional.of(existing));

        bootstrap.run(null);

        verify(users, never()).create(any());
        verify(relationships, never()).grant(any(), any(), anyString(), anyString());
    }

    @Test
    void anotherOwnerOrAnOrphanedAssignmentStopsStartUp() {
        BaseUser other = new BaseUser();
        other.setEmail("someone@else.com");
        when(relationships.findByResourceAndRole(ResourceRef.global(), "OWNER")).thenReturn(Set.of(owner("US2", null, null)));
        when(users.findById("US2")).thenReturn(Optional.of(other));
        assertThatThrownBy(() -> bootstrap.run(null)).hasMessageContaining("owner identity mismatch")
                .hasMessageContaining("someone@else.com");

        when(users.findById("US2")).thenReturn(Optional.empty());
        assertThatThrownBy(() -> bootstrap.run(null)).hasMessageContaining("orphaned OWNER assignment")
                .hasMessageContaining("RL1");
    }

    @Test
    void anOwnerEmailAndPasswordAreRequired() {
        props.getBootstrap().getOwner().setPassword(null);
        assertThatThrownBy(() -> bootstrap.run(null)).hasMessageContaining("tsk.auth.bootstrap.owner.password");
        props.getBootstrap().getOwner().setEmail(null);
        props.getBootstrap().getOwner().setPassword("x");
        assertThatThrownBy(() -> bootstrap.run(null)).hasMessageContaining("tsk.auth.bootstrap.owner.email");
        assertThat(new OwnerBootstrap(users, credentials, relationships, IdAssigner.withDefaults(),
                new UserType(BaseUser.class), props)).isNotNull();
        verify(users, never()).create(any());
        verify(credentials, never()).save(eq(null));
    }
}
