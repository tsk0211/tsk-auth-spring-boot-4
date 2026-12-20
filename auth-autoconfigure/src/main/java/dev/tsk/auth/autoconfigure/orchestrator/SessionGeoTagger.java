package dev.tsk.auth.autoconfigure.orchestrator;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.port.IpGeolocationService;
import dev.tsk.auth.core.port.SessionStore;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** Looks up where a new session's address is, in the background, and stores it on the session. Best-effort. */
final class SessionGeoTagger {

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(AuthOrchestrator.class);

    /**
     * Dedicated thread pool for blocking geolocation HTTP calls.
     * L-5 fix: bounded fixed pool (max 8 threads) — prevents thread exhaustion under
     * login spikes when the geo API is slow. Excess lookups are silently dropped
     * (geo is best-effort and never blocks auth).
     */
    private static final ThreadFactory GEO_THREAD_FACTORY = new ThreadFactory() {
        private final AtomicInteger idx = new AtomicInteger(1);
        @Override
        public Thread newThread(Runnable r) {
            Thread t = new Thread(r, "tsk-geo-" + idx.getAndIncrement());
            t.setDaemon(true);
            return t;
        }
    };
    private static final Executor GEO_EXECUTOR = new ThreadPoolExecutor(
            2, 8,
            60L, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(128),
            GEO_THREAD_FACTORY,
            new ThreadPoolExecutor.DiscardPolicy()); // drop, never block auth

    private final IpGeolocationService geoService; // null if geolocation disabled
    private final SessionStore sessionStore;
    private final ObjectMapper objectMapper;

    SessionGeoTagger(IpGeolocationService geoService, SessionStore sessionStore, ObjectMapper objectMapper) {
        this.geoService = geoService;
        this.sessionStore = sessionStore;
        this.objectMapper = objectMapper;
    }

    /** Geolocation lookup — async on a dedicated pool, never blocks the login response. */
    void tagLater(String sessionId, String ipAddress) {
        if (geoService == null || ipAddress == null) return;
        CompletableFuture.runAsync(() -> {
            try {
                geoService.lookup(ipAddress).ifPresent(geo -> {
                    String json = toJson(geo);
                    if (json != null) sessionStore.updateGeolocation(sessionId, json);
                });
            } catch (Exception e) {
                log.warn("[tsk-auth] Async geolocation update failed for session {}: {}",
                        sessionId, e.getMessage());
            }
        }, GEO_EXECUTOR);
    }

    private String toJson(Object obj) {
        try { return objectMapper.writeValueAsString(obj); } catch (Exception e) { return null; }
    }
}
