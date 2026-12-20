package dev.tsk.auth.provider.oauth2;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * GitHub's {@code /user} object carries no verification claim, and its {@code email} is {@code null} when the user
 * keeps their address private. The verified addresses are only available from {@code GET /user/emails}, which needs the
 * {@code user:email} scope. This class turns that list into the two attributes the mapper reads.
 *
 * <p>The verified flag travels in {@link #ATTR_EMAIL_VERIFIED}, a key only this class sets and which is always removed
 * from what GitHub sent first, so a provider response can never assert it. Any failure (no scope, network, bad JSON)
 * leaves the login exactly as it was before: unverified, no auto-linking.
 */
public final class GithubEmails {

    /** Set only by {@link #enrich}; GitHub's own attributes are stripped of it. */
    public static final String ATTR_EMAIL_VERIFIED = "tsk_github_email_verified";
    public static final String SCOPE = "user:email";
    static final String EMAILS_URL = "https://api.github.com/user/emails";

    private GithubEmails() {}

    /** Fetches the signed-in user's addresses; returns an empty list on any failure. */
    public interface Client {
        List<Map<String, Object>> fetch(String accessToken);
    }

    /**
     * Returns a copy of {@code attrs} with {@code email} filled from the verified primary address when GitHub gave none,
     * and {@link #ATTR_EMAIL_VERIFIED} set to whether the address in use is a verified one of this user.
     */
    public static Map<String, Object> enrich(Map<String, Object> attrs, List<Map<String, Object>> emails) {
        Map<String, Object> out = new HashMap<>(attrs);
        out.remove(ATTR_EMAIL_VERIFIED);

        java.util.Set<String> verified = new java.util.HashSet<>();
        String primaryVerified = null;
        for (Map<String, Object> e : emails) {
            if (!(e.get("email") instanceof String address) || address.isBlank()) continue;
            if (!Boolean.TRUE.equals(e.get("verified"))) continue;
            verified.add(address.toLowerCase(Locale.ROOT));
            if (primaryVerified == null && Boolean.TRUE.equals(e.get("primary"))) primaryVerified = address;
        }

        Object current = attrs.get("email");
        if (current instanceof String s && !s.isBlank()) {
            out.put(ATTR_EMAIL_VERIFIED, verified.contains(s.toLowerCase(Locale.ROOT)));
        } else if (primaryVerified != null) {
            out.put("email", primaryVerified);
            out.put(ATTR_EMAIL_VERIFIED, true);
        } else {
            out.put(ATTR_EMAIL_VERIFIED, false);
        }
        return out;
    }

    /** The real client: fixed host and path, short timeouts, never throws. */
    public static Client httpClient() {
        return new HttpEmailClient(URI.create(EMAILS_URL));
    }

    /** The same client against another address; only the tests point it elsewhere. */
    static Client httpClient(URI emailsUrl) {
        return new HttpEmailClient(emailsUrl);
    }

    private static final class HttpEmailClient implements Client {
        private static final Logger log = LoggerFactory.getLogger(HttpEmailClient.class);
        private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        private final ObjectMapper mapper = new ObjectMapper();
        private final URI emailsUrl;

        private HttpEmailClient(URI emailsUrl) {
            this.emailsUrl = emailsUrl;
        }

        @Override
        public List<Map<String, Object>> fetch(String accessToken) {
            try {
                HttpRequest request = HttpRequest.newBuilder(emailsUrl)
                        .timeout(Duration.ofSeconds(10))
                        .header("Authorization", "Bearer " + accessToken)
                        .header("Accept", "application/vnd.github+json")
                        .header("X-GitHub-Api-Version", "2022-11-28")
                        .header("User-Agent", "tsk-auth")
                        .GET().build();
                HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
                if (response.statusCode() != 200) {
                    log.warn("[tsk-auth] GitHub /user/emails answered {}: the login stays unverified", response.statusCode());
                    return List.of();
                }
                return mapper.readValue(response.body(), new TypeReference<List<Map<String, Object>>>() {});
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return List.of();
            } catch (Exception e) {
                log.warn("[tsk-auth] GitHub /user/emails could not be read ({}): the login stays unverified", e.getClass().getSimpleName());
                return List.of();
            }
        }
    }
}
