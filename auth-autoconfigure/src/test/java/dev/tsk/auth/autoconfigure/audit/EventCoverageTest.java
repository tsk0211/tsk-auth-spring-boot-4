package dev.tsk.auth.autoconfigure.audit;

import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * "Every event is audited" only means something if every event type is actually raised somewhere. This reads the main sources
 * of every module and fails when an event type (other than a deprecated one) is never published, so a new type that nobody
 * wires up, or a publishing site that is deleted, cannot go unnoticed.
 */
class EventCoverageTest {

    /** A file that raises events: it builds {@code AuthEvent}s or goes through the shared publishing helper. */
    private static final Pattern PUBLISHES = Pattern.compile("AuthEvent\\s*\\.\\s*of\\(|new\\s+AuthEvent\\(|EventPublishing\\s*\\.|publishAfterCommit\\(|\\.publish\\(");
    /** Any mention of an event type. */
    private static final Pattern MENTION = Pattern.compile("\\bEventType\\.([A-Z][A-Z_]+)");

    private static Path repositoryRoot() {
        Path here = Paths.get("").toAbsolutePath();
        // surefire runs in the module folder; the repository root is the folder that holds auth-core
        for (Path p = here; p != null; p = p.getParent()) {
            if (Files.isDirectory(p.resolve("auth-core"))) return p;
        }
        throw new IllegalStateException("repository root not found from " + here);
    }

    private static Set<EventType> publishedInMainSources() throws IOException {
        Set<EventType> found = EnumSet.noneOf(EventType.class);
        try (Stream<Path> files = Files.walk(repositoryRoot())) {
            List<Path> sources = files
                    .filter(p -> p.toString().endsWith(".java"))
                    .filter(p -> p.toString().contains("/src/main/java/"))
                    .filter(p -> !p.toString().contains("/sample/"))
                    .toList();
            for (Path source : sources) {
                String text = Files.readString(source);
                // Mapping tables (severity, notification wording) mention every type without raising any: only files that
                // publish count, and the enum's own file never does.
                if (source.getFileName().toString().equals("AuthEventPublisher.java") || !PUBLISHES.matcher(text).find()) continue;
                Matcher m = MENTION.matcher(text);
                while (m.find()) {
                    try {
                        found.add(EventType.valueOf(m.group(1)));
                    } catch (IllegalArgumentException ignored) {
                        // not an event type name
                    }
                }
            }
        }
        return found;
    }

    /**
     * Raised by the application, not by the library, and declared here so the application's own code can use the same
     * vocabulary (and so the notifications and severity tables know them): no library action deactivates a user, and the
     * subscription life cycle (completed, renewed, expired, cancelled) belongs to the application's billing integration
     * ({@code SubscriptionPort}); the library only learns of it at sign-in and publishing there would repeat on every attempt.
     */
    private static final Set<EventType> RAISED_BY_THE_APPLICATION = EnumSet.of(EventType.USER_DEACTIVATED,
            EventType.SUBSCRIPTION_COMPLETED, EventType.SUBSCRIPTION_RENEWED, EventType.SUBSCRIPTION_EXPIRED,
            EventType.SUBSCRIPTION_CANCELLED);

    @Test
    void everyEventTypeThatIsNotDeprecatedIsPublishedSomewhere() throws Exception {
        Set<EventType> published = publishedInMainSources();
        List<String> never = new ArrayList<>();
        for (EventType type : EventType.values()) {
            boolean deprecated = EventType.class.getField(type.name()).isAnnotationPresent(Deprecated.class);
            if (!deprecated && !RAISED_BY_THE_APPLICATION.contains(type) && !published.contains(type)) never.add(type.name());
        }

        assertThat(never).as("event types that are never published: wire them up, or mark them @Deprecated").isEmpty();
    }

    @Test
    void theEventsAddedForTheAuditTrailAreAllRaised() throws Exception {
        assertThat(publishedInMainSources()).contains(EventType.ADMIN_ACTION_DENIED, EventType.ACCESS_DENIED,
                EventType.BACKUP_CODES_VIEWED, EventType.STEP_UP_FAILED, EventType.IDENTITY_LINKED, EventType.USERS_VIEWED,
                EventType.AUDIT_VIEWED, EventType.RATE_LIMITED);
    }
}
