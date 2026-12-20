package dev.tsk.auth.core.notify;

import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.GeoLocation;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.IpGeolocationService;
import dev.tsk.auth.core.util.DeviceInfoParser;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Publishes {@link EventType#NEW_DEVICE_LOGIN} when a user signs in from a device they have not used before
 * ("we noticed a sign-in from Windows — Chrome near Pune").
 *
 * <p><b>What "new" means.</b> The sign-in's device label ({@link DeviceInfoParser#toDisplayLabel}: OS + browser,
 * e.g. "Windows 10/11 — Chrome") is compared with the label of every earlier session the user has had, active,
 * expired or revoked. No match = new device. A user with no earlier sessions at all (first ever sign-in) is
 * never alerted. No extra table or cookie is needed.
 *
 * <p><b>Known limit.</b> A second computer with the same OS and browser looks like the first one, so it does not
 * alert. A cookie-based device id would close that gap at the cost of false alerts whenever cookies are cleared.
 *
 * <p><b>Location.</b> When an {@link IpGeolocationService} is configured the alert waits for the lookup so it can
 * say "near Pune, India". The lookup runs on a small dedicated pool; if the pool is full, the lookup fails or
 * there is no geo service, the alert is sent without a location. It is never dropped and never delays the
 * sign-in. IP-based location is approximate, so the text says "near".
 *
 * <p>Nothing in here may fail a login: every error is logged and swallowed.
 */
public class NewDeviceAlerts {

    private static final System.Logger log = System.getLogger(NewDeviceAlerts.class.getName());

    private static final AtomicInteger THREAD_IDX = new AtomicInteger(1);
    private static final Executor DEFAULT_GEO_POOL = new ThreadPoolExecutor(
            1, 4, 60L, TimeUnit.SECONDS, new ArrayBlockingQueue<>(64),
            r -> {
                Thread t = new Thread(r, "tsk-new-device-" + THREAD_IDX.getAndIncrement());
                t.setDaemon(true);
                return t;
            },
            new ThreadPoolExecutor.AbortPolicy());   // reject loudly so the caller can alert without a location

    private final AuthEventPublisher publisher;
    private final IpGeolocationService geo;   // nullable
    private final Executor geoPool;

    public NewDeviceAlerts(AuthEventPublisher publisher, IpGeolocationService geo) {
        this(publisher, geo, DEFAULT_GEO_POOL);
    }

    /** For tests: supply the pool (e.g. a direct executor, or one that rejects). */
    public NewDeviceAlerts(AuthEventPublisher publisher, IpGeolocationService geo, Executor geoPool) {
        this.publisher = publisher;
        this.geo = geo;
        this.geoPool = geoPool;
    }

    /** True when {@code deviceInfo} matches no session in {@code history}. An empty history is "first login", not new. */
    public static boolean isNewDevice(List<AuthSessionModel> history, String deviceInfo) {
        if (history == null || history.isEmpty()) return false;
        String label = DeviceInfoParser.toDisplayLabel(deviceInfo);
        for (AuthSessionModel s : history) {
            if (label.equals(DeviceInfoParser.toDisplayLabel(s.getDeviceInfo()))) return false;
        }
        return true;
    }

    /**
     * @param historyBeforeThisLogin the user's sessions as they were BEFORE the session for this sign-in was saved
     *                               (pass null if they could not be read: no alert, never a false one)
     */
    public void onLogin(String userId, String provider, String ip, String deviceInfo,
                        List<AuthSessionModel> historyBeforeThisLogin) {
        try {
            if (publisher == null || userId == null || !isNewDevice(historyBeforeThisLogin, deviceInfo)) return;

            Map<String, String> meta = new LinkedHashMap<>();
            meta.put("device", DeviceInfoParser.toDisplayLabel(deviceInfo));

            if (geo == null || ip == null || ip.isBlank()) {
                publish(userId, provider, ip, deviceInfo, meta);
                return;
            }
            try {
                geoPool.execute(() -> {
                    try {
                        Optional<GeoLocation> loc = geo.lookup(ip);
                        loc.ifPresent(l -> addLocation(meta, l));
                    } catch (Exception e) {
                        log.log(System.Logger.Level.WARNING, "[tsk-auth] New-device alert: location lookup failed for user {0}: {1}", userId, e.getMessage());
                    }
                    publish(userId, provider, ip, deviceInfo, meta);
                });
            } catch (RejectedExecutionException busy) {
                publish(userId, provider, ip, deviceInfo, meta);   // pool full: alert now, without a location
            }
        } catch (Exception e) {
            log.log(System.Logger.Level.WARNING, "[tsk-auth] New-device check failed for user {0}: {1}", userId, e.getMessage());
        }
    }

    private static void addLocation(Map<String, String> meta, GeoLocation l) {
        StringBuilder text = new StringBuilder();
        for (String part : new String[]{l.getCity(), l.getRegion(), l.getCountryName()}) {
            if (part != null && !part.isBlank() && !text.toString().contains(part)) {
                if (text.length() > 0) text.append(", ");
                text.append(part);
            }
        }
        if (l.getCity() != null) meta.put("city", l.getCity());
        if (l.getRegion() != null) meta.put("region", l.getRegion());
        if (l.getCountryName() != null) meta.put("country", l.getCountryName());
        if (text.length() > 0) meta.put("location", text.toString());
    }

    private void publish(String userId, String provider, String ip, String deviceInfo, Map<String, String> meta) {
        try {
            publisher.publish(AuthEvent.of(EventType.NEW_DEVICE_LOGIN, userId, provider, ip, deviceInfo, true, meta));
        } catch (Exception e) {
            log.log(System.Logger.Level.WARNING, "[tsk-auth] New-device alert could not be published for user {0}: {1}", userId, e.getMessage());
        }
    }
}
