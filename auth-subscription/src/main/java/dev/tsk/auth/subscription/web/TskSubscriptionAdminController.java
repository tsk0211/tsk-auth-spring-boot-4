package dev.tsk.auth.subscription.web;

import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.core.port.SubscriptionStore;
import dev.tsk.auth.core.port.SubscriptionUpdatePort;
import dev.tsk.auth.spring.authorize.Authorize;
import dev.tsk.auth.subscription.enforce.EnforcementMode;
import dev.tsk.auth.subscription.enforce.EnforcementModeSource;
import dev.tsk.auth.subscription.plan.PlanAdmin;
import dev.tsk.auth.subscription.plan.PlanRequest;
import dev.tsk.auth.subscription.plan.TskPlanPermissions;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import static dev.tsk.auth.subscription.web.WebReplies.blankToNull;
import static dev.tsk.auth.subscription.web.WebReplies.error;
import static dev.tsk.auth.subscription.web.WebReplies.run;

/** Default {@link SubscriptionAdminApi}: plans and users need {@code plan:write}, the enforcement mode {@code system:ownership}. */
@RestController
public class TskSubscriptionAdminController implements SubscriptionAdminApi {

    private static final String OWNERSHIP = "system:ownership";
    private static final String PLAN_WRITE = TskPlanPermissions.PLAN_WRITE;

    private final PlanAdmin plans;
    private final SubscriptionUpdatePort updates;
    private final SubscriptionStore store;
    private final SubscriptionPort port;
    private final EnforcementModeSource modes;
    private final int historyLimit;

    public TskSubscriptionAdminController(PlanAdmin plans, SubscriptionUpdatePort updates, SubscriptionStore store,
                                          SubscriptionPort port, EnforcementModeSource modes, int historyLimit) {
        this.plans = plans;
        this.updates = updates;
        this.store = store;
        this.port = port;
        this.modes = modes;
        this.historyLimit = historyLimit;
    }

    @Override
    @Authorize(PLAN_WRITE)
    public ResponseEntity<?> plans() {
        return ResponseEntity.ok(plans.list());
    }

    @Override
    @Authorize(PLAN_WRITE)
    public ResponseEntity<?> createPlan(PlanRequest body, Authentication auth) {
        return run(() -> ResponseEntity.status(HttpStatus.CREATED).body(plans.create(body, actor(auth))));
    }

    @Override
    @Authorize(PLAN_WRITE)
    public ResponseEntity<?> plan(String code) {
        return run(() -> ResponseEntity.ok(Map.of("plan", plans.get(code), "versions", plans.versions(code))));
    }

    @Override
    @Authorize(PLAN_WRITE)
    public ResponseEntity<?> addVersion(String code, PlanRequest body, Authentication auth) {
        return run(() -> ResponseEntity.status(HttpStatus.CREATED).body(plans.addVersion(code, body, actor(auth))));
    }

    @Override
    @Authorize(PLAN_WRITE)
    public ResponseEntity<?> setStatus(String code, StatusRequest body, Authentication auth) {
        return run(() -> ResponseEntity.ok(plans.setStatus(code,
                body == null || body.status() == null ? null : dev.tsk.auth.core.model.PlanStatus.valueOf(
                        body.status().trim().toUpperCase(Locale.ROOT)), actor(auth))));
    }

    @Override
    @Authorize(PLAN_WRITE)
    public ResponseEntity<?> user(String userId) {
        return run(() -> {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("subscription", updates.current(userId).orElse(null));
            out.put("effective", port.getForUser(userId));
            out.put("history", store.history(userId, historyLimit));
            return ResponseEntity.ok(out);
        });
    }

    @Override
    @Authorize(PLAN_WRITE)
    public ResponseEntity<?> changeUser(String userId, UserRequest body, Authentication auth) {
        return run(() -> {
            if (body == null) throw new IllegalArgumentException("body is required");
            SubscriptionChange.Builder b = SubscriptionChange.forUser(userId).plan(blankToNull(body.plan()))
                    .cancelAtPeriodEnd(body.cancelAtPeriodEnd()).source("admin").actor(actor(auth)).reason(body.reason());
            if (body.status() != null) b.status(SubscriptionInfo.Status.valueOf(body.status().trim().toUpperCase(Locale.ROOT)));
            if (Boolean.TRUE.equals(body.noPeriodEnd())) b.noPeriodEnd();
            else if (body.periodEnd() != null) b.periodEnd(instant(body.periodEnd()));
            return ResponseEntity.ok(updates.apply(b.build()));
        });
    }

    @Override
    @Authorize(OWNERSHIP)
    public ResponseEntity<?> enforcement() {
        return ResponseEntity.ok(Map.of("mode", modes.current(), "overridable", modes.overridable()));
    }

    @Override
    @Authorize(OWNERSHIP)
    public ResponseEntity<?> setEnforcement(ModeRequest body, Authentication auth) {
        return run(() -> {
            if (!modes.overridable()) return error(HttpStatus.CONFLICT, "runtime_override_off");
            String m = body == null ? null : blankToNull(body.mode());
            modes.override(m == null ? null : EnforcementMode.valueOf(m.trim().toUpperCase(Locale.ROOT)), actor(auth));
            return enforcement();
        });
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    private static Instant instant(String s) {
        try {
            return Instant.parse(s.trim());
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("periodEnd must be an ISO-8601 instant");
        }
    }

    private static String actor(Authentication auth) {
        return auth == null ? null : auth.getName();
    }
}
