package dev.tsk.payments.web;

import jakarta.servlet.http.HttpServletRequest;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/** Reads a webhook exactly as sent: the raw body (signatures are over these bytes) and the headers. */
final class WebhookBodies {

    private WebhookBodies() {
    }

    /** The body as UTF-8, or {@code null} when it is longer than {@code maxBodySize}. */
    static String read(HttpServletRequest request, int maxBodySize) throws IOException {
        if (request.getContentLengthLong() > maxBodySize) return null;
        try (InputStream in = request.getInputStream()) {
            byte[] bytes = in.readNBytes(maxBodySize + 1);
            return bytes.length > maxBodySize ? null : new String(bytes, StandardCharsets.UTF_8);
        }
    }

    static Map<String, String> headers(HttpServletRequest request) {
        Map<String, String> out = new HashMap<>();
        for (String name : Collections.list(request.getHeaderNames())) out.put(name, request.getHeader(name));
        return out;
    }
}
