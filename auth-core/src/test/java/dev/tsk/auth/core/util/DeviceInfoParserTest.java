package dev.tsk.auth.core.util;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class DeviceInfoParserTest {

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Version/17.0 Mobile/15E148 Safari/604.1 | iPhone — Safari",
            "Mozilla/5.0 (iPad; CPU OS 17_0) CriOS/120.0 Mobile Safari | iPad — Chrome (iOS)",
            "Mozilla/5.0 (Linux; Android 14) SamsungBrowser/23.0 Chrome/115.0 Mobile Safari/537.36 | Android — Samsung Browser",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0 Safari/537.36 Edg/120.0 | Windows 10/11 — Edge",
            "Mozilla/5.0 (Windows NT 6.1) Chrome/120.0 Safari/537.36 OPR/105.0 | Windows — Opera",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Version/17.0 Safari/605.1.15 | macOS — Safari",
            "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/121.0 | Linux — Firefox",
            "Mozilla/5.0 (X11; CrOS x86_64) Chrome/120.0 Safari/537.36 | ChromeOS — Chrome",
            "Mozilla/5.0 (X11; Ubuntu) Chromium/120.0 Chrome/120.0 Safari/537.36 | Unknown — Chromium",
            "Mozilla/5.0 (iPhone) FxiOS/121.0 Mobile Safari | iPhone — Firefox (iOS)",
            "Mozilla/5.0 (iPhone) Mobile Safari | iPhone — Mobile Safari",
            "curl/7.88.1 | API client — curl/7.88.1",
            "python-requests/2.31 | Python — Requests",
            "okhttp/4.12.0 | Android app — OkHttp",
            "Apache-HttpClient/4.5 | Java HTTP — Unknown",
            "PostmanRuntime/7.36 | Postman — Postman",
            "SomethingElse/1.0 | Unknown — Unknown"
    })
    void aUserAgentBecomesAShortLabel(String userAgent, String label) {
        assertThat(DeviceInfoParser.toDisplayLabel(userAgent)).isEqualTo(label);
    }

    @Test
    void missingAgentsAndLongOnesAreHandled() {
        assertThat(DeviceInfoParser.toDisplayLabel(null)).isEqualTo("Unknown device");
        assertThat(DeviceInfoParser.toDisplayLabel(" ")).isEqualTo("Unknown device");
        assertThat(DeviceInfoParser.sanitize(null)).isNull();
        assertThat(DeviceInfoParser.sanitize("short")).isEqualTo("short");
        assertThat(DeviceInfoParser.sanitize("x".repeat(600))).hasSize(512);
    }
}
