package dev.tsk.auth.autoconfigure.registration;

import dev.tsk.auth.core.password.PasswordPolicy;
import dev.tsk.auth.core.password.PasswordPolicyException;
import dev.tsk.auth.core.password.PasswordViolation;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RegistrationPasswordPolicyTest {

    private RegistrationService service(UserStore users) {
        when(users.create(any())).thenAnswer(i -> i.getArgument(0));
        return new RegistrationService(users, mock(CredentialStore.class), new dev.tsk.auth.core.id.IdAssigner(spec -> "U1"),
                new dev.tsk.auth.core.user.UserType(dev.tsk.auth.core.model.BaseUser.class), user -> {}, null, EmailDomainPolicy.allowAll());
    }

    @Test
    void aPasswordWithTheEmailNameIsRefusedBeforeTheStore() {
        UserStore users = mock(UserStore.class);
        assertThatThrownBy(() -> service(users).register("tushar@gmail.com", null, "tushar-2026", null))
                .isInstanceOf(PasswordPolicyException.class)
                .satisfies(e -> assertThat(((PasswordPolicyException) e).getViolations())
                        .extracting(PasswordViolation::code).containsExactly(PasswordViolation.CONTAINS_IDENTITY));
        verify(users, never()).create(any());
    }

    @Test
    void aCommonPasswordIsRefused() {
        UserStore users = mock(UserStore.class);
        assertThatThrownBy(() -> service(users).register("me@gmail.com", null, "Password123", null))
                .isInstanceOf(PasswordPolicyException.class);
        verify(users, never()).create(any());
    }

    @Test
    void aReplacementPolicyGetsTheEmailAndUsername() {
        List<String> seen = new ArrayList<>();
        PasswordPolicy own = (String password, Collection<String> identity) -> { seen.addAll(identity); return List.of(); };
        RegistrationService s = service(mock(UserStore.class));
        s.setPasswordPolicy(own);
        assertThat(s.register("me@gmail.com", "meuser", "Password123", null).getId()).isEqualTo("U1");
        assertThat(seen).containsExactly("me@gmail.com", "meuser");
    }
}
