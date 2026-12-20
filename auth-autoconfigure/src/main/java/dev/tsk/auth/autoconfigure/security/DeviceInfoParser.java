package dev.tsk.auth.autoconfigure.security;

/**
 * Kept so existing imports keep compiling. The implementation moved to auth-core
 * ({@link dev.tsk.auth.core.util.DeviceInfoParser}) so modules that cannot depend on auth-autoconfigure
 * (e.g. the OAuth2 provider) label devices exactly the same way.
 */
public final class DeviceInfoParser {
    private DeviceInfoParser() {}

    public static String toDisplayLabel(String rawUserAgent) {
        return dev.tsk.auth.core.util.DeviceInfoParser.toDisplayLabel(rawUserAgent);
    }

    public static String sanitize(String rawUserAgent) {
        return dev.tsk.auth.core.util.DeviceInfoParser.sanitize(rawUserAgent);
    }
}
