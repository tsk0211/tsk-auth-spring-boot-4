package dev.tsk.auth.autoconfigure.event;

import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.autoconfigure.security.DeviceInfoParser;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.Map;

/**
 * Publishes an auth event from a controller or service — safely, and at the right moment.
 *
 * <ul>
 *   <li><b>After commit.</b> If a transaction is active (an app may wrap a call in {@code @Transactional}) the
 *       event is held until it commits, so a rolled-back change never produces an event, a Kafka message or a
 *       notification for something that did not happen. Without a transaction it is published immediately.</li>
 *   <li><b>Never throws.</b> A failing publisher must not turn a successful password change into a 500, so
 *       failures are logged and swallowed — the same contract the other publishers already honour.</li>
 *   <li><b>A {@code null} publisher is fine</b> (older constructors that predate events pass none).</li>
 * </ul>
 */
public final class EventPublishing {

    private static final Logger log = LoggerFactory.getLogger(EventPublishing.class);

    private EventPublishing() {}

    /** Publishes after the surrounding transaction commits (or now, if there is none). Never throws. */
    public static void afterCommit(AuthEventPublisher publisher, AuthEvent event) {
        if (publisher == null || event == null) return;
        try {
            if (TransactionSynchronizationManager.isActualTransactionActive()) {
                TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                    @Override
                    public void afterCommit() {
                        publishQuietly(publisher, event);
                    }
                });
            } else {
                publishQuietly(publisher, event);
            }
        } catch (RuntimeException e) {
            log.warn("[tsk-auth] Could not publish {}: {}", event.type(), e.getClass().getSimpleName());
        }
    }

    /**
     * Convenience for request handlers: fills in the client IP (through the trusted-proxy aware extractor when
     * one is available) and the sanitized User-Agent, then publishes after commit.
     */
    public static void publish(AuthEventPublisher publisher, ClientIpExtractor ipExtractor, HttpServletRequest request,
                               EventType type, String userId, Map<String, String> metadata) {
        if (publisher == null) return;
        String ip = null;
        String device = null;
        if (request != null) {
            ip = ipExtractor != null ? ipExtractor.extract(request) : request.getRemoteAddr();
            device = DeviceInfoParser.sanitize(request.getHeader("User-Agent"));
        }
        afterCommit(publisher, AuthEvent.of(type, userId, "local", ip, device, true, metadata));
    }

    /** As above, for events that report an outcome (a refusal is {@code success = false}) and a source other than "local". */
    public static void publish(AuthEventPublisher publisher, ClientIpExtractor ipExtractor, HttpServletRequest request,
                               EventType type, String userId, String provider, boolean success, Map<String, String> metadata) {
        if (publisher == null) return;
        String ip = null;
        String device = null;
        if (request != null) {
            ip = ipExtractor != null ? ipExtractor.extract(request) : request.getRemoteAddr();
            device = DeviceInfoParser.sanitize(request.getHeader("User-Agent"));
        }
        afterCommit(publisher, AuthEvent.of(type, userId, provider, ip, device, success, metadata));
    }

    /** The request being handled on this thread, or null (for code that is not passed it). */
    public static HttpServletRequest currentRequest() {
        var attributes = org.springframework.web.context.request.RequestContextHolder.getRequestAttributes();
        return attributes instanceof org.springframework.web.context.request.ServletRequestAttributes servlet ? servlet.getRequest() : null;
    }

    private static void publishQuietly(AuthEventPublisher publisher, AuthEvent event) {
        try {
            publisher.publish(event);
        } catch (RuntimeException e) {
            log.warn("[tsk-auth] Event {} could not be published: {}", event.type(), e.getClass().getSimpleName());
        }
    }
}
