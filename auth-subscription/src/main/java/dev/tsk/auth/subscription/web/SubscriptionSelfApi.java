package dev.tsk.auth.subscription.web;

import dev.tsk.auth.core.api.TskAuthApi;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;

/**
 * A signed-in user's own subscription. Every endpoint needs a signed-in user.
 * <pre>
 *   GET  /subscriptions/plans          plans open to subscribers, with their current version
 *   GET  /subscriptions/me             the user's subscription, what login sees, their plan and their usage
 *   POST /subscriptions/me/checkout    {"plan", "currency"?, "provider"?}: the gateway page to subscribe on
 *   POST /subscriptions/me/trial       {"plan"}: start the plan's free trial (once per user)
 *   POST /subscriptions/me/plan        {"plan", "when": "NOW" | "PERIOD_END"}: upgrade or downgrade
 *   POST /subscriptions/me/cancel      {"atPeriodEnd": true}: back to the free plan, now or at the end of the period
 * </pre>
 * Replace the behaviour by registering your own bean that implements this interface.
 */
@RequestMapping("/subscriptions")
public interface SubscriptionSelfApi extends TskAuthApi {

    record CheckoutRequest(String plan, String currency, String provider) { }

    record PlanRequest(String plan, String when) { }

    record CancelRequest(Boolean atPeriodEnd) { }

    @GetMapping("/plans")
    ResponseEntity<?> plans();

    @GetMapping("/me")
    ResponseEntity<?> me(Authentication auth);

    @PostMapping("/me/checkout")
    ResponseEntity<?> checkout(@RequestBody CheckoutRequest body, Authentication auth);

    @PostMapping("/me/trial")
    ResponseEntity<?> trial(@RequestBody PlanRequest body, Authentication auth);

    @PostMapping("/me/plan")
    ResponseEntity<?> changePlan(@RequestBody PlanRequest body, Authentication auth);

    @PostMapping("/me/cancel")
    ResponseEntity<?> cancel(@RequestBody(required = false) CancelRequest body, Authentication auth);
}
