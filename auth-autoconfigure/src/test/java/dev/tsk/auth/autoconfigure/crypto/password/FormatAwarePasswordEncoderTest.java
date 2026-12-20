package dev.tsk.auth.autoconfigure.crypto.password;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FormatAwarePasswordEncoderTest {

    /** What every tsk-auth release so far has stored. */
    private static final String LEGACY = new BCryptPasswordEncoder(12).encode("s3cret-pass");

    private static FormatAwarePasswordEncoder argon2() {
        return FormatAwarePasswordEncoder.argon2(16, 32, 1, 1024, 1);
    }

    @Test
    void legacyBcrypt12HashesKeepVerifyingWhateverTheSettings() {
        for (FormatAwarePasswordEncoder e : new FormatAwarePasswordEncoder[] {
                FormatAwarePasswordEncoder.bcrypt(12), FormatAwarePasswordEncoder.bcrypt(10), argon2() }) {
            assertThat(e.matches("s3cret-pass", LEGACY)).isTrue();
            assertThat(e.matches("wrong", LEGACY)).isFalse();
        }
    }

    @Test
    void defaultStrengthWritesTheSameFormatAsBefore() {
        FormatAwarePasswordEncoder e = FormatAwarePasswordEncoder.bcrypt(12);
        String hash = e.encode("pw-123456");
        assertThat(hash).startsWith("$2a$12$");
        assertThat(new BCryptPasswordEncoder(12).matches("pw-123456", hash)).isTrue();
        assertThat(e.upgradeEncoding(hash)).isFalse();
        assertThat(e.upgradeEncoding(LEGACY)).isFalse();
    }

    @Test
    void changedStrengthWritesNewCostAndFlagsOldHashes() {
        FormatAwarePasswordEncoder e = FormatAwarePasswordEncoder.bcrypt(10);
        String hash = e.encode("pw-123456");
        assertThat(hash).startsWith("$2a$10$");
        assertThat(e.matches("pw-123456", hash)).isTrue();
        assertThat(e.upgradeEncoding(LEGACY)).isTrue();
        assertThat(e.upgradeEncoding(hash)).isFalse();
    }

    @Test
    void argon2WritesArgon2idAndStillReadsBcrypt() {
        FormatAwarePasswordEncoder e = argon2();
        String hash = e.encode("pw-123456");
        assertThat(hash).startsWith("$argon2id$");
        assertThat(e.matches("pw-123456", hash)).isTrue();
        assertThat(e.upgradeEncoding(hash)).isFalse();
        assertThat(e.upgradeEncoding(LEGACY)).isTrue();
        // Switching back to BCrypt still reads the Argon2 hashes written meanwhile.
        FormatAwarePasswordEncoder back = FormatAwarePasswordEncoder.bcrypt(12);
        assertThat(back.matches("pw-123456", hash)).isTrue();
        assertThat(back.upgradeEncoding(hash)).isTrue();
    }

    @Test
    void springPrefixedHashesVerify() {
        String prefixed = "{bcrypt}" + new BCryptPasswordEncoder(10).encode("pw-123456");
        assertThat(FormatAwarePasswordEncoder.bcrypt(12).matches("pw-123456", prefixed)).isTrue();
    }

    @Test
    void emptyOrUnknownInputNeverMatches() {
        FormatAwarePasswordEncoder e = FormatAwarePasswordEncoder.bcrypt(12);
        assertThat(e.matches(null, LEGACY)).isFalse();
        assertThat(e.matches("x", null)).isFalse();
        assertThat(e.matches("x", "")).isFalse();
        assertThat(e.matches("x", "plaintext")).isFalse();
        assertThat(e.upgradeEncoding(null)).isFalse();
    }

    @Test
    void strengthOutOfRangeIsRefused() {
        assertThatThrownBy(() -> FormatAwarePasswordEncoder.bcrypt(3)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> FormatAwarePasswordEncoder.bcrypt(32)).isInstanceOf(IllegalArgumentException.class);
    }
}
