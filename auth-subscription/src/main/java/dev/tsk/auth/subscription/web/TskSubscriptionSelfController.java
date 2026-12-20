package dev.tsk.auth.subscription.web;

import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.core.port.SubscriptionUpdatePort;
import dev.tsk.auth.subscription.entitle.Entitlements;
import dev.tsk.auth.subscription.lifecycle.PlanChangeTiming;
import dev.tsk.auth.subscription.lifecycle.SubscriptionLifecycle;
import dev.tsk.auth.subscription.quota.QuotaService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;

import static dev.tsk.auth.subscription.web.WebReplies.blankToNull;
import static dev.tsk.auth.subscription.web.WebReplies.error;
import static dev.tsk.auth.subscription.web.WebReplies.run;

/** Default {@link SubscriptionSelfApi}: each call acts on the signed-in user only. */
@RestController
public class TskSubscriptionSelfController implements SubscriptionSelfApi {

    private final SubscriptionLifecycle lifecycle;
    private final SubscriptionUpdatePort updates;
    private final SubscriptionPort port;
    private final Entitlements entitlements;
    private final QuotaService quotas;
    private final PlanCatalog catalog;

    public TskSubscriptionSelfController(SubscriptionLifecycle lifecycle, SubscriptionUpdatePort updates, SubscriptionPort port,
                                         Entitlements entitlements, QuotaService quotas, PlanCatalog catalog) {
        this.lifecycle = lifecycle;
        this.updates = updates;
        this.port = port;
        this.entitlements = entitlements;
        this.quotas = quotas;
        this.catalog = catalog;
    }

    @Override
    public ResponseEntity<?> plans() {
        return ResponseEntity.ok(catalog.plans().stream().filter(p -> p.status() == PlanStatus.ACTIVE)
                .map(p -> catalog.current(p.code()).orElse(null)).filter(v -> v != null).toList());
    }

    @Override
    public ResponseEntity<?> me(Authentication auth) {
        return signedIn(auth, user -> {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("subscription", updates.current(user).orElse(null));
            out.put("effective", port.getForUser(user));
            out.put("plan", entitlements.plan(user).orElse(null));
            out.put("usage", quotas.usage(user));
            return ResponseEntity.ok(out);
        });
    }

    @Override
    public ResponseEntity<?> checkout(CheckoutRequest body, Authentication auth) {
        return signedIn(auth, user -> ResponseEntity.ok(lifecycle.checkout(user, plan(body == null ? null : body.plan()),
                body.currency(), blankToNull(body.provider()))));
    }

    @Override
    public ResponseEntity<?> trial(PlanRequest body, Authentication auth) {
        return signedIn(auth, user -> ResponseEntity.ok(lifecycle.startTrial(user, plan(body == null ? null : body.plan()))));
    }

    @Override
    public ResponseEntity<?> changePlan(PlanRequest body, Authentication auth) {
        return signedIn(auth, user -> ResponseEntity.ok(lifecycle.changePlan(user, plan(body == null ? null : body.plan()),
                timing(body.when()))));
    }

    @Override
    public ResponseEntity<?> cancel(CancelRequest body, Authentication auth) {
        boolean atEnd = body == null || body.atPeriodEnd() == null || body.atPeriodEnd();
        return signedIn(auth, user -> ResponseEntity.ok(lifecycle.cancel(user, atEnd)));
    }

    private static ResponseEntity<?> signedIn(Authentication auth, Function<String, ResponseEntity<?>> action) {
        if (auth == null || auth.getName() == null) return error(HttpStatus.UNAUTHORIZED, "sign_in_required");
        return run(() -> action.apply(auth.getName()));
    }

    private static String plan(String plan) {
        String p = blankToNull(plan);
        if (p == null) throw new IllegalArgumentException("plan is required");
        return p.toLowerCase(Locale.ROOT);
    }

    private static PlanChangeTiming timing(String when) {
        String w = blankToNull(when);
        if (w == null) return PlanChangeTiming.NOW;
        try {
            return PlanChangeTiming.valueOf(w.toUpperCase(Locale.ROOT).replace('-', '_'));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("when must be NOW or PERIOD_END");
        }
    }
}
