package dev.tsk.auth.autoconfigure.registration;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class EmailDomainPolicyTest {

    private final EmailDomainPolicy strict = new EmailDomainPolicy(false);

    @Test
    void placeholderDomainsAreRejected() {
        for (String e : List.of("a@example.com", "a@EXAMPLE.COM", "a@example.org", "a@example.net", "a@mail.example.com",
                "a@localhost", "a@corp.test", "a@x.invalid", "a@foo.example", "a@host.localhost", "a@example.com.")) {
            assertThat(strict.permits(e)).as(e).isFalse();
        }
    }

    @Test
    void realDomainsAndLookalikesArePermitted() {
        for (String e : List.of("a@gmail.com", "a@counterexample.com", "a@example.co.uk", "a@notexample.com",
                "a@mytest.com", "a@test.com", "a@corp.io")) {
            assertThat(strict.permits(e)).as(e).isTrue();
        }
    }

    @Test
    void allowingReservedDomainsPermitsEverything() {
        assertThat(new EmailDomainPolicy(true).permits("a@example.com")).isTrue();
        assertThat(EmailDomainPolicy.allowAll().permits("a@localhost")).isTrue();
    }

    private RegistrationService service(EmailDomainPolicy policy, UserStore users) {
        when(users.create(any())).thenAnswer(i -> i.getArgument(0));
        return new RegistrationService(users, mock(CredentialStore.class), new dev.tsk.auth.core.id.IdAssigner(spec -> "U1"), new dev.tsk.auth.core.user.UserType(dev.tsk.auth.core.model.BaseUser.class), user -> {}, null, policy);
    }

    @Test
    void registrationRefusesAPlaceholderDomainBeforeTouchingTheStore() {
        UserStore users = mock(UserStore.class);
        assertThatThrownBy(() -> service(strict, users).register("me@example.com", null, "long-enough-1", null))
                .isInstanceOf(RegistrationService.RegistrationException.class)
                .hasMessageContaining("real email");
        verify(users, never()).create(any());
    }

    @Test
    void aMalformedEmailIsAnInvalidRegistrationNotAConflict() {
        for (String bad : List.of("not-an-email", "double@@gmail.com", "no-domain@", "dots@gmail..com", "dot@.gmail.com",
                "space in@gmail.com", "@gmail.com", "a@b")) {
            UserStore users = mock(UserStore.class);
            assertThatThrownBy(() -> service(strict, users).register(bad, null, "long-enough-1", null))
                    .as(bad)
                    .isInstanceOf(RegistrationService.InvalidRegistrationException.class)
                    .hasMessage("Invalid email address");
            verify(users, never()).create(any());
        }
    }

    @Test
    void registrationAcceptsARealDomainAndThePermissiveSettingAcceptsExample() {
        assertThat(service(strict, mock(UserStore.class)).register("me@gmail.com", null, "long-enough-1", null).getId()).isEqualTo("U1");
        assertThat(service(new EmailDomainPolicy(true), mock(UserStore.class)).register("me@example.com", null, "long-enough-1", null)
                .getEmail()).isEqualTo("me@example.com");
    }

    @Test
    void theOlderConstructorsKeepTheirPermissiveBehaviour() {
        UserStore users = mock(UserStore.class);
        when(users.create(any())).thenAnswer(i -> i.getArgument(0));
        RegistrationService old = new RegistrationService(users, mock(CredentialStore.class), new dev.tsk.auth.core.id.IdAssigner(spec -> "U1"), new dev.tsk.auth.core.user.UserType(dev.tsk.auth.core.model.BaseUser.class), user -> {});
        assertThat(old.register("me@example.com", null, "long-enough-1", null).getEmail()).isEqualTo("me@example.com");
    }
}
