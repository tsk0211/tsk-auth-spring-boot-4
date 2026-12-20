package dev.tsk.auth.autoconfigure.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The client address keys the login lockout and the rate limits, so a caller who can choose it can switch them off.
 */
class ClientIpExtractorTest {

    private static MockHttpServletRequest from(String remoteAddr, String header, String... values) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr(remoteAddr);
        for (String value : values) request.addHeader(header, value);
        return request;
    }

    @Test
    @DisplayName("without trust-proxy the socket address is used and headers are ignored")
    void headersIgnoredWithoutTrustProxy() {
        var extractor = new ClientIpExtractor(false, "X-Forwarded-For", List.of());
        assertThat(extractor.extract(from("203.0.113.9", "X-Forwarded-For", "1.2.3.4"))).isEqualTo("203.0.113.9");
    }

    @Test
    @DisplayName("a header from a connection that is not a trusted proxy is ignored")
    void headerFromAnUntrustedPeerIsIgnored() {
        var extractor = new ClientIpExtractor(true, "X-Forwarded-For", List.of());
        assertThat(extractor.extract(from("203.0.113.9", "X-Forwarded-For", "1.2.3.4"))).isEqualTo("203.0.113.9");
    }

    @Test
    @DisplayName("X-Forwarded-For: the client cannot choose its address by sending its own entries (leftmost is spoofable)")
    void spoofedLeftmostEntryIsNotUsed() {
        var extractor = new ClientIpExtractor(true, "X-Forwarded-For", List.of());
        // The client sent "6.6.6.6"; the load balancer (10.0.0.5) appended the address it really saw.
        assertThat(extractor.extract(from("10.0.0.5", "X-Forwarded-For", "6.6.6.6, 198.51.100.7")))
                .isEqualTo("198.51.100.7");
    }

    @Test
    @DisplayName("X-Forwarded-For: trusted proxy hops on the right are skipped")
    void trustedProxyHopsAreSkipped() {
        var extractor = new ClientIpExtractor(true, "X-Forwarded-For", List.of());
        assertThat(extractor.extract(from("10.0.0.5", "X-Forwarded-For", "6.6.6.6, 198.51.100.7, 10.1.2.3")))
                .isEqualTo("198.51.100.7");
    }

    @Test
    @DisplayName("X-Forwarded-For: a CDN range listed in trusted-proxy-cidrs is skipped too")
    void configuredProxyRangesAreSkipped() {
        var extractor = new ClientIpExtractor(true, "X-Forwarded-For", List.of("192.0.2.0/24"));
        assertThat(extractor.extract(from("10.0.0.5", "X-Forwarded-For", "198.51.100.7, 192.0.2.44")))
                .isEqualTo("198.51.100.7");
    }

    @Test
    @DisplayName("X-Forwarded-For sent as several header lines is read as one list")
    void severalHeaderLinesAreOneList() {
        var extractor = new ClientIpExtractor(true, "X-Forwarded-For", List.of());
        assertThat(extractor.extract(from("10.0.0.5", "X-Forwarded-For", "6.6.6.6", "198.51.100.7")))
                .isEqualTo("198.51.100.7");
    }

    @Test
    @DisplayName("a single-valued header (CF-Connecting-IP) is used as is")
    void singleValuedHeader() {
        var extractor = new ClientIpExtractor(true, "CF-Connecting-IP", List.of());
        assertThat(extractor.extract(from("10.0.0.5", "CF-Connecting-IP", "198.51.100.7"))).isEqualTo("198.51.100.7");
    }

    @Test
    @DisplayName("a value that is not an IP address is never used (it ends up in a column, a rate-limit key and the logs)")
    void nonIpValuesAreRefused() {
        var extractor = new ClientIpExtractor(true, "X-Forwarded-For", List.of());
        assertThat(extractor.extract(from("10.0.0.5", "X-Forwarded-For", "<script>alert(1)</script>"))).isEqualTo("10.0.0.5");
        assertThat(extractor.extract(from("10.0.0.5", "X-Forwarded-For", "1.2.3.4".repeat(20)))).isEqualTo("10.0.0.5");
        assertThat(extractor.extract(from("10.0.0.5", "X-Forwarded-For", "unknown"))).isEqualTo("10.0.0.5");
    }

    @Test
    @DisplayName("no header: the socket address")
    void noHeader() {
        var extractor = new ClientIpExtractor(true, "X-Forwarded-For", List.of());
        assertThat(extractor.extract(from("10.0.0.5", "X-Other", "x"))).isEqualTo("10.0.0.5");
    }

    @Test
    @DisplayName("IPv6: loopback and unique-local proxies are trusted, public IPv6 and every IPv4 address are not matched by IPv6 blocks")
    void ipv6Proxies() {
        var extractor = new ClientIpExtractor(true, "X-Forwarded-For", List.of());
        assertThat(extractor.extract(from("::1", "X-Forwarded-For", "2001:db8::7"))).isEqualTo("2001:db8::7");
        assertThat(extractor.extract(from("fd12:3456::1", "X-Forwarded-For", "2001:db8::7"))).isEqualTo("2001:db8::7");
        assertThat(extractor.extract(from("2001:db8::99", "X-Forwarded-For", "2001:db8::7"))).isEqualTo("2001:db8::99");
        assertThat(extractor.extract(from("8.8.8.8", "X-Forwarded-For", "2001:db8::7"))).isEqualTo("8.8.8.8");
    }

    @Test
    @DisplayName("CIDR blocks are matched bit by bit, not by octet")
    void cidrPrefixes() {
        assertThat(ClientIpExtractor.CidrBlock.of("172.16.0.0/12").contains("172.31.255.255")).isTrue();
        assertThat(ClientIpExtractor.CidrBlock.of("172.16.0.0/12").contains("172.32.0.1")).isFalse();
        assertThat(ClientIpExtractor.CidrBlock.of("192.0.2.128/25").contains("192.0.2.200")).isTrue();
        assertThat(ClientIpExtractor.CidrBlock.of("192.0.2.128/25").contains("192.0.2.1")).isFalse();
        assertThat(ClientIpExtractor.CidrBlock.of("::1/128").contains("10.0.0.1")).isFalse();
        assertThat(ClientIpExtractor.CidrBlock.of("0.0.0.0/0").contains("8.8.8.8")).isTrue();
    }

    @Test
    @DisplayName("a malformed trusted-proxy-cidrs entry fails at startup")
    void malformedCidrFails() {
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> new ClientIpExtractor(true, "X-Forwarded-For", List.of("not-a-cidr")))
                .isInstanceOf(IllegalArgumentException.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> new ClientIpExtractor(true, "X-Forwarded-For", List.of("10.0.0.0/33")))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("every entry a trusted proxy (an internal caller): the leftmost entry")
    void allEntriesTrusted() {
        var extractor = new ClientIpExtractor(true, "X-Forwarded-For", List.of());
        assertThat(extractor.extract(from("10.0.0.5", "X-Forwarded-For", "10.9.9.9, 10.1.2.3"))).isEqualTo("10.9.9.9");
    }
}
