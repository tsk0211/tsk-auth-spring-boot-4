package dev.tsk.auth.core.util;

/** Small URL and path helpers, written as loops so they run in linear time on any input. */
public final class UrlPaths {

    private UrlPaths() {}

    /** Drops every trailing {@code /}, so {@code https://x.org//} becomes {@code https://x.org}. */
    public static String stripTrailingSlashes(String s) {
        int end = s.length();
        while (end > 0 && s.charAt(end - 1) == '/') end--;
        return s.substring(0, end);
    }
}
