package dev.tsk.sample.it;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * One "browser": its own cookie jar, and the tokens of the user signed in through it. Redirects are never followed,
 * so a 302 is seen as a 302.
 */
final class Client {

    private static final ObjectMapper JSON = new ObjectMapper();

    final String base;
    private final HttpClient http;

    /** A small explicit cookie jar: name to cookie. Sent back only when the request path is under the cookie's path. */
    private final Map<String, StoredCookie> jar = new LinkedHashMap<>();

    private record StoredCookie(String value, String path, boolean httpOnly) { }

    String accessToken;
    String sessionId;
    String userId;
    String email;

    Client(String base) {
        this.base = base;
        this.http = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(5))
                .build();
    }

    static Client gateway() {
        return new Client(Stack.gateway());
    }

    record Resp(int status, String body, HttpHeaders headers) {
        JsonNode json() {
            try {
                return body == null || body.isBlank() ? JSON.nullNode() : JSON.readTree(body);
            } catch (IOException e) {
                throw new IllegalStateException("Not JSON: " + body, e);
            }
        }

        String text(String field) {
            JsonNode n = json().get(field);
            return n == null || n.isNull() ? null : n.asText();
        }

        String header(String name) {
            return headers.firstValue(name).orElse(null);
        }
    }

    // ── raw calls ──────────────────────────────────────────────────────────────

    Resp send(String method, String path, Object body, Map<String, String> headers) {
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + path)).timeout(Duration.ofSeconds(20));
            if (body != null) {
                b.header("Content-Type", "application/json");
            }
            for (Map.Entry<String, String> h : headers.entrySet()) {
                b.header(h.getKey(), h.getValue());
            }
            String cookieHeader = cookieHeaderFor(path);
            if (!cookieHeader.isEmpty()) {
                b.header("Cookie", cookieHeader);
            }
            String payload = body == null ? null : (body instanceof String s ? s : JSON.writeValueAsString(body));
            b.method(method, payload == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(payload));
            HttpResponse<String> r = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
            storeCookies(r.headers());
            return new Resp(r.statusCode(), r.body(), r.headers());
        } catch (IOException | InterruptedException e) {
            throw new IllegalStateException(method + " " + path + " failed: " + e, e);
        }
    }

    Resp anonymous(String method, String path, Object body) {
        return send(method, path, body, Map.of());
    }

    /** A call as the signed-in user (bearer token). */
    Resp call(String method, String path, Object body) {
        Map<String, String> h = new LinkedHashMap<>();
        if (accessToken != null) {
            h.put("Authorization", "Bearer " + accessToken);
        }
        return send(method, path, body, h);
    }

    Resp get(String path) {
        return call("GET", path, null);
    }

    Resp post(String path, Object body) {
        return call("POST", path, body);
    }

    Resp as(String token, String method, String path, Object body) {
        return send(method, path, body, Map.of("Authorization", "Bearer " + token));
    }

    // ── cookies ────────────────────────────────────────────────────────────────

    String cookie(String name) {
        StoredCookie c = jar.get(name);
        return c == null ? null : c.value();
    }

    boolean cookieIsHttpOnly(String name) {
        StoredCookie c = jar.get(name);
        return c != null && c.httpOnly();
    }

    String cookiePath(String name) {
        StoredCookie c = jar.get(name);
        return c == null ? null : c.path();
    }

    /** Forgets every cookie, like closing the browser. */
    void clearCookies() {
        jar.clear();
    }

    private String cookieHeaderFor(String requestPath) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, StoredCookie> e : jar.entrySet()) {
            String path = e.getValue().path();
            if (requestPath.startsWith(path) || path.equals("/")) {
                if (sb.length() > 0) {
                    sb.append("; ");
                }
                sb.append(e.getKey()).append('=').append(e.getValue().value());
            }
        }
        return sb.toString();
    }

    private void storeCookies(HttpHeaders headers) {
        for (String line : headers.allValues("set-cookie")) {
            String[] parts = line.split(";");
            int eq = parts[0].indexOf('=');
            if (eq < 0) {
                continue;
            }
            String name = parts[0].substring(0, eq).trim();
            String value = parts[0].substring(eq + 1).trim();
            String path = "/";
            boolean httpOnly = false;
            boolean expired = value.isEmpty();
            for (int i = 1; i < parts.length; i++) {
                String attr = parts[i].trim();
                if (attr.regionMatches(true, 0, "Path=", 0, 5)) {
                    path = attr.substring(5);
                } else if (attr.equalsIgnoreCase("HttpOnly")) {
                    httpOnly = true;
                } else if (attr.regionMatches(true, 0, "Max-Age=", 0, 8) && attr.substring(8).trim().equals("0")) {
                    expired = true;
                }
            }
            if (expired) {
                jar.remove(name);
            } else {
                jar.put(name, new StoredCookie(value, path, httpOnly));
            }
        }
    }

    // ── sign-up and login ──────────────────────────────────────────────────────

    static final String PASSWORD = "long-password-1";

    static String uniqueEmail(String prefix) {
        return prefix + "-" + UUID.randomUUID().toString().substring(0, 8) + "@example.com";
    }

    /** Signs up with the sample's required custom field and returns the response. */
    Resp signUp(String email, String password, String displayName) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", email);
        body.put("password", password);
        if (displayName != null) {
            body.put("displayName", displayName);
        }
        return anonymous("POST", "/v1/auth/accounts", body);
    }

    /** Starts a login and returns its id (the "ls..." value). */
    String startLogin(String identifier) {
        Resp r = anonymous("POST", "/v1/auth/sessions", Map.of("identifier", identifier));
        if (r.status() != 201) {
            throw new IllegalStateException("start login: " + r.status() + " " + r.body());
        }
        return r.text("id");
    }

    Resp submitFactor(String loginId, Map<String, Object> body) {
        return anonymous("POST", "/v1/auth/sessions/" + loginId + "/factors", body);
    }

    /** Password login for an account without a second factor. Stores the tokens and returns the response. */
    Resp login(String identifier, String password) {
        String loginId = startLogin(identifier);
        Resp r = submitFactor(loginId, Map.of("value", password));
        if (r.status() == 201) {
            remember(r, identifier);
        }
        return r;
    }

    void remember(Resp loginResponse, String identifier) {
        accessToken = loginResponse.text("accessToken");
        sessionId = loginResponse.text("sessionId");
        userId = loginResponse.text("userId");
        email = identifier;
    }

    /** A fresh account that is signed in and has no second factor. */
    static Client newUser(String prefix) {
        Client c = gateway();
        String email = uniqueEmail(prefix);
        Resp up = c.signUp(email, PASSWORD, "Test " + prefix);
        if (up.status() != 201) {
            throw new IllegalStateException("sign-up failed: " + up.status() + " " + up.body());
        }
        Resp in = c.login(email, PASSWORD);
        if (in.status() != 201) {
            throw new IllegalStateException("login failed: " + in.status() + " " + in.body());
        }
        return c;
    }

    /** The platform owner (the bootstrap administrator). */
    static Client owner() {
        Client c = gateway();
        Resp in = c.login(Stack.OWNER_EMAIL, Stack.OWNER_PASSWORD);
        if (in.status() != 201) {
            throw new IllegalStateException("owner login failed: " + in.status() + " " + in.body());
        }
        return c;
    }
}
