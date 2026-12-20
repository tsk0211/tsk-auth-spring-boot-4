package dev.tsk.auth.autoconfigure.security;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;

/**
 * Extracts the real client IP address from an HTTP request, safely handling
 * reverse proxies, load balancers, CDNs, and Kubernetes ingress controllers.
 *
 * ## The problem
 *
 * {@code HttpServletRequest.getRemoteAddr()} returns the direct socket connection IP.
 * Behind nginx / AWS ALB / CloudFlare, that is the infrastructure IP (10.x.x.x or
 * 104.x.x.x), not the user's IP.  Storing the proxy IP:
 *   - makes every session look like it comes from the same device
 *   - breaks IP-based brute-force tracking (all users share the same counter)
 *   - makes the "Your devices" list useless
 *
 * ## The injection risk
 *
 * If you blindly trust X-Forwarded-For, an attacker can send:
 *   {@code X-Forwarded-For: 127.0.0.1}
 * and you'd record localhost as their IP, bypassing any IP-based restrictions.
 *
 * ## Safe rule (this implementation)
 *
 * Proxy headers are only trusted when {@code trust-proxy=true} AND the direct socket
 * connection ({@code getRemoteAddr()}) is itself within the configured trusted CIDRs
 * (default: RFC 1918 private ranges).  If the incoming connection is from the public
 * internet, the attacker controls any X-Forwarded-For value they send, so we ignore it.
 *
 * ## Which entry of the header is used when trust-proxy=true
 *
 *   - CF-Connecting-IP / X-Real-IP: a single address written by the proxy, used as is.
 *   - X-Forwarded-For (the default): the entry added by the outermost <i>trusted</i> proxy, found by walking the list
 *     from the right and skipping trusted proxy addresses. The leftmost entry is client-controlled and is never used.
 *     A proxy chain whose outer hops are not RFC 1918 (a CDN) must list their ranges in {@code trusted-proxy-cidrs},
 *     otherwise the address of the CDN edge is what you get.
 *   - Anything that is not shaped like an IP address, or no header at all: getRemoteAddr().
 *
 * ## Configuration
 *
 * <pre>
 * tsk.auth.client-ip:
 *   trust-proxy: true                      # default: false (safe for direct internet exposure)
 *   trusted-header: CF-Connecting-IP       # which header to read (default: X-Forwarded-For)
 *   trusted-proxy-cidrs:                   # extra trusted CIDR blocks beyond RFC 1918
 *     - 192.0.2.0/24
 * </pre>
 *
 * For a typical nginx setup:     trusted-header: X-Real-IP
 * For a CloudFlare setup:        trusted-header: CF-Connecting-IP
 * For AWS ALB:                   trusted-header: X-Forwarded-For (ALB appends to XFF)
 * For direct internet (no proxy): trust-proxy: false (default)
 */
public class ClientIpExtractor implements dev.tsk.auth.core.port.ClientIpResolver {

    private static final Logger log = LoggerFactory.getLogger(ClientIpExtractor.class);

    // RFC 1918 private ranges + loopback + link-local — always trusted as proxy IPs
    @SuppressWarnings("java:S1313") // standard private, loopback and link-local ranges, not deployment addresses
    private static final List<CidrBlock> RFC1918_BLOCKS = List.of(
            CidrBlock.of("10.0.0.0/8"),
            CidrBlock.of("172.16.0.0/12"),
            CidrBlock.of("192.168.0.0/16"),
            CidrBlock.of("127.0.0.0/8"),
            CidrBlock.of("::1/128"),
            CidrBlock.of("169.254.0.0/16"),
            CidrBlock.of("fc00::/7")
    );

    private final boolean       trustProxy;
    private final String        trustedHeader;
    private final List<CidrBlock> additionalTrustedCidrs;

    public ClientIpExtractor(boolean trustProxy, String trustedHeader,
                             List<String> additionalTrustedCidrStrings) {
        this.trustProxy    = trustProxy;
        this.trustedHeader = trustedHeader != null ? trustedHeader.trim() : "X-Forwarded-For";
        this.additionalTrustedCidrs = (additionalTrustedCidrStrings == null)
                ? List.of()
                : additionalTrustedCidrStrings.stream()
                        .map(CidrBlock::of)
                        .toList();
    }

    /**
     * Extract the real client IP.
     *
     * <ul>
     *   <li>If {@code trustProxy=false}: always returns {@code getRemoteAddr()}.
     *       Safe when the app is directly internet-facing.</li>
     *   <li>If {@code trustProxy=true}: reads the configured header, but only when
     *       {@code getRemoteAddr()} is itself a trusted proxy IP.
     *       Prevents external actors from injecting fake XFF headers.</li>
     * </ul>
     */
    public String extract(HttpServletRequest request) {
        return resolve(request.getRemoteAddr(), name -> java.util.Collections.list(request.getHeaders(name)));
    }

    @Override
    public String resolve(String directIp, java.util.function.Function<String, List<String>> headerValues) {
        if (!trustProxy) {
            return directIp;
        }

        // Only trust proxy headers when the direct connection is from a known proxy
        if (!isTrustedProxy(directIp)) {
            log.debug("[tsk-auth] trust-proxy=true but direct IP {} is not in trusted CIDR — " +
                      "using direct IP to prevent XFF injection", directIp);
            return directIp;
        }

        List<String> lines = headerValues.apply(trustedHeader);
        String candidate = "X-Forwarded-For".equalsIgnoreCase(trustedHeader)
                ? rightmostUntrusted(lines)
                : singleValue(lines == null || lines.isEmpty() ? null : lines.get(0));
        // Whatever the header held, it ends up as a session column, a rate-limit key and a log line:
        // anything that is not an IP address is not used.
        return candidate != null && looksLikeIp(candidate) ? candidate : directIp;
    }

    /**
     * X-Forwarded-For is a list that every proxy <i>appends</i> to, so only the entries added by our own proxies can be
     * believed; anything to their left was written by the client. Walk from the right, skipping the addresses of
     * trusted proxies, and take the first one that is not: that is the address our outermost trusted proxy saw. (The
     * leftmost entry, which this used to take, is whatever the client chose to send, so rotating it defeated every
     * per-IP limit.) If every entry is a trusted proxy, the request came from inside: the leftmost entry is used.
     */
    private String rightmostUntrusted(List<String> headerLines) {
        List<String> entries = new java.util.ArrayList<>();
        if (headerLines != null) for (String line : headerLines) {
            for (String part : line.split(",")) {
                String trimmed = part.trim();
                if (!trimmed.isEmpty()) entries.add(trimmed);
            }
        }
        if (entries.isEmpty()) return null;
        for (int i = entries.size() - 1; i >= 0; i--) {
            if (!isTrustedProxy(entries.get(i))) return entries.get(i);
        }
        return entries.get(0);
    }

    /** CF-Connecting-IP, X-Real-IP and the like carry one address, set by the proxy itself. */
    private static String singleValue(String headerValue) {
        if (headerValue == null || headerValue.isBlank()) return null;
        return headerValue.split(",")[0].trim();
    }

    private static boolean looksLikeIp(String value) {
        return parseLiteral(value) != null;
    }

    private boolean isTrustedProxy(String ip) {
        for (CidrBlock block : RFC1918_BLOCKS) {
            if (block.contains(ip)) return true;
        }
        for (CidrBlock block : additionalTrustedCidrs) {
            if (block.contains(ip)) return true;
        }
        return false;
    }

    // ── Lightweight CIDR matcher — no external dependency ─────────────────────────

    /**
     * Parses an IP address literal (IPv4 dotted quad, or IPv6) into its bytes, or returns null. Never resolves a
     * name: IPv6 text is only handed to the JDK after a character check that leaves no room for a host name.
     */
    static byte[] parseLiteral(String text) {
        if (text == null) return null;
        String s = text.trim();
        if (s.isEmpty() || s.length() > 45) return null;
        if (s.indexOf(':') < 0) {
            String[] octets = s.split("\\.", -1);
            if (octets.length != 4) return null;
            byte[] out = new byte[4];
            for (int i = 0; i < 4; i++) {
                String o = octets[i];
                if (o.isEmpty() || o.length() > 3) return null;
                for (int k = 0; k < o.length(); k++) if (o.charAt(k) < '0' || o.charAt(k) > '9') return null;
                int v = Integer.parseInt(o);
                if (v > 255) return null;
                out[i] = (byte) v;
            }
            return out;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = c == ':' || c == '.' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) return null;
        }
        try {
            return java.net.InetAddress.getByName(s).getAddress();   // a literal: no lookup happens
        } catch (java.net.UnknownHostException | RuntimeException e) {
            return null;
        }
    }

    /** An IPv4 or IPv6 CIDR block. An address of the other family never matches (it used to match everything). */
    static final class CidrBlock {

        private final String raw;
        private final byte[] network;
        private final int    prefix;

        private CidrBlock(String raw, byte[] network, int prefix) {
            this.raw     = raw;
            this.network = network;
            this.prefix  = prefix;
        }

        static CidrBlock of(String cidr) {
            String[] parts = cidr.trim().split("/");
            byte[] addr = parseLiteral(parts[0]);
            if (addr == null || parts.length > 2) {
                throw new IllegalArgumentException("Invalid CIDR block: " + cidr);
            }
            int prefix = parts.length == 2 ? Integer.parseInt(parts[1].trim()) : addr.length * 8;
            if (prefix < 0 || prefix > addr.length * 8) {
                throw new IllegalArgumentException("Invalid CIDR prefix length: " + cidr);
            }
            return new CidrBlock(cidr, addr, prefix);
        }

        boolean contains(String ip) {
            byte[] candidate = parseLiteral(ip);
            if (candidate == null || candidate.length != network.length) return false;
            int fullBytes = prefix / 8;
            for (int i = 0; i < fullBytes; i++) {
                if (candidate[i] != network[i]) return false;
            }
            int remainder = prefix % 8;
            if (remainder == 0) return true;
            int mask = (0xFF << (8 - remainder)) & 0xFF;
            return (candidate[fullBytes] & mask) == (network[fullBytes] & mask);
        }

        @Override public String toString() { return raw; }
    }
}
