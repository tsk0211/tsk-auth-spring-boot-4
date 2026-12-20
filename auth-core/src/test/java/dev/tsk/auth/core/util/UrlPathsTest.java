package dev.tsk.auth.core.util;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class UrlPathsTest {

    @ParameterizedTest
    @CsvSource(value = {"https://x.io/,https://x.io", "https://x.io///,https://x.io", "https://x.io,https://x.io",
            "/,''", "'',''", "a/b/,a/b"})
    void stripsOnlyTrailingSlashes(String input, String expected) {
        assertThat(UrlPaths.stripTrailingSlashes(input)).isEqualTo(expected);
    }
}
