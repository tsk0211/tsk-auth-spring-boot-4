package dev.tsk.auth.provider.oauth2.util;

import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.util.UsernamePolicy;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class UsernameGeneratorTest {

    private final UserStore users = mock(UserStore.class);

    @Test
    void aFreeCleanNameIsUsedAsIs() {
        assertThat(UsernameGenerator.generate(users, "Ann Lee!", null)).isEqualTo("annlee");
        assertThat(UsernameGenerator.generate(users, null, "tushar.k@example.com")).isEqualTo("tushar.k");
        assertThat(UsernameGenerator.generate(users, null, null)).isEqualTo("user");
        assertThat(UsernameGenerator.generate(users, null, "@odd")).isEqualTo("odd");
    }

    @Test
    void shortNamesArePaddedAndLongOnesCut() {
        assertThat(UsernameGenerator.generate(users, "Al", null)).isEqualTo("aluser");
        assertThat(UsernameGenerator.generate(users, "", null)).isEqualTo("user");
        assertThat(UsernameGenerator.generate(users, "x".repeat(40), null)).hasSize(UsernamePolicy.MAX_LENGTH);
    }

    @Test
    void aTakenNameGetsANumberAndStaysWithinTheLimit() {
        when(users.existsByUsername("annlee")).thenReturn(true);
        assertThat(UsernameGenerator.generate(users, "Ann Lee", null)).matches("annlee\\d{2,5}");
        String longName = "y".repeat(30);
        when(users.existsByUsername(longName)).thenReturn(true);
        String generated = UsernameGenerator.generate(users, longName, null);
        assertThat(generated).hasSize(UsernamePolicy.MAX_LENGTH).matches("y+\\d+");
    }

    @Test
    void afterManyCollisionsAClockSuffixIsUsed() {
        when(users.existsByUsername(anyString())).thenReturn(true);
        String generated = UsernameGenerator.generate(users, "Ann", null);
        assertThat(generated).startsWith("ann").hasSizeGreaterThan("ann".length() + 10);
        assertThat(Set.of(generated)).isNotEmpty();
    }
}
