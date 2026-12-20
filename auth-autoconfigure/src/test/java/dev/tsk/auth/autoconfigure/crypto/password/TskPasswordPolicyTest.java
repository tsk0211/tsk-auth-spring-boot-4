package dev.tsk.auth.autoconfigure.crypto.password;

import dev.tsk.auth.core.password.PasswordPolicyException;
import dev.tsk.auth.core.password.PasswordViolation;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TskPasswordPolicyTest {

    private final TskPasswordPolicy policy = TskPasswordPolicy.defaults();

    private List<String> codes(String password, String... identity) {
        return policy.check(password, java.util.Arrays.asList(identity)).stream().map(PasswordViolation::code).toList();
    }

    @Test
    void acceptsAGoodPassword() {
        assertTrue(codes("Blue-Kettle-42", "alice@x.com").isEmpty());
        assertTrue(policy.check("Blue-Kettle-42").isEmpty());
    }

    @Test
    void tooShortAtSevenButNotEight() {
        assertEquals(List.of(PasswordViolation.TOO_SHORT), codes("abc1234"));
        assertTrue(codes("kqzd1739").isEmpty());
        assertEquals(List.of(PasswordViolation.TOO_SHORT), codes(null));
    }

    @Test
    void tooLongIsCountedInBytes() {
        assertTrue(codes("1" + "a".repeat(71)).isEmpty());
        assertEquals(List.of(PasswordViolation.TOO_LONG), codes("1" + "a".repeat(72)));
        assertEquals(List.of(PasswordViolation.TOO_LONG), codes("1" + "é".repeat(36)));
    }

    @Test
    void needsTwoKindsOfCharacter() {
        assertEquals(List.of(PasswordViolation.TOO_SIMPLE), codes("kettlebluesky"));
        assertTrue(codes("kettlebluesky7").isEmpty());
        assertEquals(4, TskPasswordPolicy.characterClasses("aA1!"));
    }

    @Test
    void rejectsCommonPasswordsWhateverTheCase() {
        assertEquals(List.of(PasswordViolation.TOO_COMMON), codes("Password123"));
        assertEquals(List.of(PasswordViolation.TOO_SIMPLE, PasswordViolation.TOO_COMMON), codes("12345678"));
    }

    @Test
    void rejectsTheEmailNameOrUsername() {
        assertEquals(List.of(PasswordViolation.CONTAINS_IDENTITY), codes("alice-2026!", "Alice@x.com"));
        assertEquals(List.of(PasswordViolation.CONTAINS_IDENTITY), codes("xTushar99", null, "tushar"));
        assertTrue(codes("bob-2026!", "bob@x.com").isEmpty());          // under 4 characters: not checked
    }

    @Test
    void rulesCanBeSwitchedOff() {
        TskPasswordPolicy loose = new TskPasswordPolicy(new TskPasswordPolicy.Rules(4, 72, 0, false, false), Set.of());
        assertTrue(loose.check("password123", List.of("password@x.com")).isEmpty());
        assertTrue(loose.check("aaaa").isEmpty());
    }

    @Test
    void enforceThrowsWithEveryViolation() {
        PasswordPolicyException ex = assertThrows(PasswordPolicyException.class,
                () -> policy.enforce("alice", List.of("alice@x.com")));
        assertEquals(PasswordViolation.TOO_SHORT, ex.getViolations().get(0).code());
        assertEquals("Password must be at least 8 characters", ex.getMessage());
        policy.enforce("Blue-Kettle-42", List.of("alice@x.com"));
    }

    @Test
    void badRulesAreRefused() {
        assertThrows(IllegalArgumentException.class, () -> new TskPasswordPolicy.Rules(0, 72, 2, true, true));
        assertThrows(IllegalArgumentException.class, () -> new TskPasswordPolicy.Rules(10, 8, 2, true, true));
        assertThrows(IllegalArgumentException.class, () -> new TskPasswordPolicy.Rules(8, 72, 5, true, true));
        assertThrows(IllegalArgumentException.class, () -> new TskPasswordPolicy.Rules(8, 72, -1, true, true));
    }

    @Test
    void listReaderSkipsCommentsAndBlanksAndLowerCases() throws java.io.IOException {
        String text = "# comment\n\nHunter2\n  Secret99  \n";
        Set<String> read = CommonPasswordList.read(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)));
        assertEquals(Set.of("hunter2", "secret99"), read);
        assertTrue(CommonPasswordList.bundled().contains("password123"));
    }
}
