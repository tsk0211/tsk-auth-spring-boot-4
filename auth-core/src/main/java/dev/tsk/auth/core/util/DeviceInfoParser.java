package dev.tsk.auth.core.util;

/**
 * Extracts a compact, human-readable device label from a raw User-Agent string.
 *
 * Does NOT replace a full UA parser library (uap-java, browscap).
 * Covers the cases that represent ~95% of real-world traffic with zero dependencies.
 * The raw User-Agent is still stored in the database; this is only for display.
 *
 * Output examples:
 *   "iPhone — Mobile Safari"
 *   "Android — Chrome"
 *   "Windows — Chrome"
 *   "macOS — Safari"
 *   "Linux — Firefox"
 *   "Unknown — Unknown"
 *   "API client — curl/7.88.1"     (for M2M / API clients)
 *
 * If you need richer data (exact browser version, device model), add a dependency on
 * uap-java (groupId: ua.parser, artifactId: uap-java) and wire it in here.
 */
public class DeviceInfoParser {

    private DeviceInfoParser() {}

    /**
     * Build a compact display label from a raw User-Agent string.
     *
     * @param rawUserAgent the value of the User-Agent request header
     * @return a short human-readable string like "iPhone — Mobile Safari"
     */
    public static String toDisplayLabel(String rawUserAgent) {
        if (rawUserAgent == null || rawUserAgent.isBlank()) return "Unknown device";

        String os      = detectOs(rawUserAgent);
        String browser = detectBrowser(rawUserAgent);
        return os + " — " + browser;
    }

    /**
     * Returns the raw User-Agent if it is short enough, or truncates it.
     * Stored as-is in the DB; the parsed label is for the UI only.
     */
    public static String sanitize(String rawUserAgent) {
        if (rawUserAgent == null) return null;
        // Truncate to prevent oversized DB writes while preserving the significant prefix
        return rawUserAgent.length() > 512 ? rawUserAgent.substring(0, 512) : rawUserAgent;
    }

    // ── OS detection ──────────────────────────────────────────────────────────────

    private static String detectOs(String ua) {
        // Order matters — more specific strings first

        // Mobile OSes
        if (contains(ua, "iPhone", "CPU iPhone OS")) return "iPhone";
        if (contains(ua, "iPad"))                    return "iPad";
        if (contains(ua, "Android"))                 return "Android";

        // Desktop OSes
        if (contains(ua, "Windows NT 10.0"))         return "Windows 10/11";
        if (contains(ua, "Windows NT"))              return "Windows";
        if (contains(ua, "Macintosh", "Mac OS X"))   return "macOS";
        if (contains(ua, "Linux"))                   return "Linux";
        if (contains(ua, "CrOS"))                    return "ChromeOS";

        // API clients / bots
        if (contains(ua, "curl/"))                   return "API client";
        if (contains(ua, "python-requests"))         return "Python";
        if (contains(ua, "okhttp/"))                 return "Android app";
        if (contains(ua, "Apache-HttpClient"))       return "Java HTTP";
        if (contains(ua, "Postman"))                 return "Postman";

        return "Unknown";
    }

    // ── Browser detection ─────────────────────────────────────────────────────────

    private static String detectBrowser(String ua) {
        // Order matters: Edge contains "Chrome", Chrome contains "Safari", etc.

        // Chromium-based browsers — check specific ones first
        if (contains(ua, "Edg/", "EdgA/"))          return "Edge";
        if (contains(ua, "OPR/", "Opera"))           return "Opera";
        if (contains(ua, "SamsungBrowser"))          return "Samsung Browser";
        if (contains(ua, "CriOS"))                   return "Chrome (iOS)";
        if (contains(ua, "FxiOS"))                   return "Firefox (iOS)";
        if (contains(ua, "Chrome/") && !contains(ua, "Chromium")) return "Chrome";
        if (contains(ua, "Chromium"))                return "Chromium";

        // Non-Chromium
        if (contains(ua, "Firefox/"))               return "Firefox";
        if (contains(ua, "Version/") && contains(ua, "Safari/")) return "Safari";
        if (contains(ua, "Mobile Safari"))           return "Mobile Safari";

        // API clients / tools
        if (contains(ua, "curl/"))                  return ua.split(" ")[0];  // "curl/7.88.1"
        if (contains(ua, "python-requests"))        return "Requests";
        if (contains(ua, "okhttp/"))                return "OkHttp";
        if (contains(ua, "Postman"))                return "Postman";

        return "Unknown";
    }

    private static boolean contains(String ua, String... tokens) {
        for (String token : tokens) {
            if (ua.contains(token)) return true;
        }
        return false;
    }
}
