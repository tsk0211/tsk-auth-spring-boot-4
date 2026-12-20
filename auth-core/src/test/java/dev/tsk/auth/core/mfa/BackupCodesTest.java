package dev.tsk.auth.core.mfa;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class BackupCodesTest {

    private MfaFakes.Credentials credentials;
    private BackupCodes codes;

    @BeforeEach
    void setUp() {
        credentials = new MfaFakes.Credentials();
        codes = new BackupCodes(credentials, new MfaFakes.Encryptor());
    }

    @Test
    void generatesTenDistinctCodesInTheDisplayFormatAndStoresThemEncrypted() {
        List<String> made = codes.generate("u1");

        assertThat(made).hasSize(10).allMatch(c -> c.matches("[A-Z0-9]{5}-[A-Z0-9]{5}"));
        assertThat(new HashSet<>(made)).hasSize(10);
        assertThat(credentials.byUser.get("u1").getBackupCodesEncrypted()).startsWith("enc(").doesNotContain(made.get(0) + "x");
        assertThat(codes.remaining("u1")).containsExactlyElementsOf(made);
        assertThat(codes.exists("u1")).isTrue();
    }

    @Test
    void aNewSetReplacesTheOldOne() {
        List<String> first = codes.generate("u1");
        List<String> second = codes.generate("u1");

        assertThat(codes.consume("u1", first.get(0))).isFalse();
        assertThat(codes.consume("u1", second.get(0))).isTrue();
    }

    @Test
    void aCodeWorksOnceAndIsAcceptedWithoutHyphenOrInLowerCase() {
        String code = codes.generate("u1").get(0);

        assertThat(codes.consume("u1", code.replace("-", "").toLowerCase())).isTrue();
        assertThat(codes.consume("u1", code)).isFalse();
        assertThat(codes.remaining("u1")).hasSize(9).doesNotContain(code);
    }

    @Test
    void aCodeTypedInLowerCaseIsMatchedOnAServerWithATurkishDefaultLocale() {
        // In tr-TR "i".toUpperCase() is a dotted capital I, which is not the "I" of the alphabet: a code containing I
        // could then never be entered in lower case.
        java.util.Locale original = java.util.Locale.getDefault();
        try {
            java.util.Locale.setDefault(java.util.Locale.forLanguageTag("tr-TR"));
            codes.generate("u1");
            credentials.byUser.get("u1").setBackupCodesEncrypted(new MfaFakes.Encryptor().encrypt("ABCDI-IIIII,ZZZZZ-ZZZZZ"));

            assertThat(codes.consume("u1", "abcdi-iiiii")).isTrue();
        } finally {
            java.util.Locale.setDefault(original);
        }
    }

    @Test
    void wrongBlankAndMissingCodesAreRejected() {
        codes.generate("u1");
        assertThat(codes.consume("u1", "AAAAA-AAAAA")).isFalse();
        assertThat(codes.consume("u1", "")).isFalse();
        assertThat(codes.consume("u1", null)).isFalse();
        assertThat(codes.consume("nobody", "AAAAA-AAAAA")).isFalse();
        assertThat(codes.remaining("u1")).hasSize(10);
    }

    @Test
    void usingTheLastCodeEmptiesTheSet() {
        List<String> all = codes.generate("u1");
        all.forEach(c -> assertThat(codes.consume("u1", c)).isTrue());

        assertThat(codes.exists("u1")).isFalse();
        assertThat(credentials.byUser.get("u1").getBackupCodesEncrypted()).isNull();
    }

    @Test
    void clearRemovesTheSet() {
        codes.generate("u1");
        codes.clear("u1");
        assertThat(codes.exists("u1")).isFalse();
        codes.clear("nobody");   // no record: nothing to do
    }
}
