package dev.tsk.auth.mailer;

import dev.tsk.auth.mailer.verification.VerificationCodes;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class VerificationCodesTest {

    private static final String SAFE = "23456789BCDFGHJKMNPQRSTVWXZ";

    private static EmailVerificationProperties.Code config(int length, EmailVerificationProperties.Code.Charset charset, boolean noRepeat) {
        EmailVerificationProperties.Code c = new EmailVerificationProperties().getCode();
        c.setLength(length);
        c.setCharset(charset);
        c.setNoRepeatLetters(noRepeat);
        return c;
    }

    @Test
    void theDefaultIsSixEasyToReadCharacters() {
        var c = new EmailVerificationProperties().getCode();
        assertThat(c.getLength()).isEqualTo(6);
        assertThat(c.getCharset()).isEqualTo(EmailVerificationProperties.Code.Charset.ALPHANUMERIC);
        assertThat(c.isNoRepeatLetters()).isTrue();
        assertThat(c.isChallengeHandle()).isTrue();
        assertThat(c.getCheckTagLength()).isZero();
        assertThat(new EmailVerificationProperties().getMode()).isEqualTo(EmailVerificationProperties.Mode.BOTH);
    }

    @Test
    void codesUseOnlyUnambiguousCharactersAndNeverRepeatALetterNextToItself() {
        boolean sawAdjacentDigits = false;
        boolean sawLetterAndDigit = false;
        for (int i = 0; i < 20_000; i++) {
            String code = VerificationCodes.generate(config(6, EmailVerificationProperties.Code.Charset.ALPHANUMERIC, true));
            assertThat(code).hasSize(6);
            for (int k = 0; k < code.length(); k++) {
                assertThat(SAFE).contains(String.valueOf(code.charAt(k)));
                if (k > 0 && code.charAt(k) == code.charAt(k - 1)) {
                    assertThat(Character.isDigit(code.charAt(k))).as(code).isTrue();   // "99" is fine, "XX" is not
                    sawAdjacentDigits = true;
                }
            }
            if (code.chars().anyMatch(Character::isDigit) && code.chars().anyMatch(Character::isLetter)) sawLetterAndDigit = true;
        }
        assertThat(sawAdjacentDigits).as("adjacent digits are allowed and do occur").isTrue();
        assertThat(sawLetterAndDigit).isTrue();
    }

    @Test
    void noVowelsAndNoLookAlikes() {
        for (char bad : "01OIL AEUY".toCharArray()) assertThat(SAFE).doesNotContain(String.valueOf(bad));
        assertThat(SAFE).hasSize(27);
    }

    @Test
    void digitsOnlyModeAndLengthAreConfigurable() {
        for (int i = 0; i < 500; i++) {
            assertThat(VerificationCodes.generate(config(8, EmailVerificationProperties.Code.Charset.DIGITS, true))).matches("\\d{8}");
        }
        assertThat(VerificationCodes.generate(config(4, EmailVerificationProperties.Code.Charset.ALPHANUMERIC, true))).hasSize(4);
    }

    @Test
    void codesAreNotRepeated() {
        var c = config(6, EmailVerificationProperties.Code.Charset.ALPHANUMERIC, true);
        assertThat(java.util.stream.IntStream.range(0, 2000).mapToObj(i -> VerificationCodes.generate(c)).distinct().count())
                .isGreaterThan(1990);
    }

    @Test
    void typedCodesAreReadBackLeniently() {
        assertThat(VerificationCodes.normalize("  k7m 3qd ")).isEqualTo("K7M3QD");
        assertThat(VerificationCodes.normalize(null)).isEmpty();
        assertThat(VerificationCodes.parse("k7m3qd-4821")).isEqualTo(new VerificationCodes.Parsed("K7M3QD", "4821"));
        assertThat(VerificationCodes.parse("K7M3QD–4821")).isEqualTo(new VerificationCodes.Parsed("K7M3QD", "4821"));
        assertThat(VerificationCodes.parse("K7M3QD")).isEqualTo(new VerificationCodes.Parsed("K7M3QD", ""));
    }

    @Test
    void checkDigitsAreKeyedAndBoundToEverythingTheyCover() {
        byte[] key = Fixtures.KEY;
        String base = VerificationCodes.tag(key, "tok", "u1", "a@b.com", "K7M3QD", 4);
        assertThat(base).matches("\\d{4}");
        assertThat(VerificationCodes.tag(key, "tok", "u1", "a@b.com", "K7M3QD", 4)).isEqualTo(base);            // deterministic
        assertThat(VerificationCodes.tag(key, "tok2", "u1", "a@b.com", "K7M3QD", 4)).isNotEqualTo(base);
        assertThat(VerificationCodes.tag(key, "tok", "u2", "a@b.com", "K7M3QD", 4)).isNotEqualTo(base);
        assertThat(VerificationCodes.tag(key, "tok", "u1", "c@d.com", "K7M3QD", 4)).isNotEqualTo(base);
        assertThat(VerificationCodes.tag(key, "tok", "u1", "a@b.com", "K7M3QX", 4)).isNotEqualTo(base);
        assertThat(VerificationCodes.tag("another-key-another-key-another".getBytes(), "tok", "u1", "a@b.com", "K7M3QD", 4)).isNotEqualTo(base);
        assertThat(VerificationCodes.tag(key, "tok", "u1", "a@b.com", "K7M3QD", 0)).isEmpty();
        assertThat(VerificationCodes.display("K7M3QD", base)).isEqualTo("K7M3QD-" + base);
        assertThat(VerificationCodes.display("K7M3QD", "")).isEqualTo("K7M3QD");
    }
}
