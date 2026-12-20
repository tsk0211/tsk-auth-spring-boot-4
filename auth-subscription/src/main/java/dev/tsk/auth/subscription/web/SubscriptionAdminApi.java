package dev.tsk.auth.subscription.web;

import dev.tsk.auth.core.api.TskAuthApi;
import dev.tsk.auth.subscription.plan.PlanRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;

/**
 * Managing plans and subscriptions at runtime. The plan and user endpoints need {@code plan:write} (OWNER and ADMIN hold
 * it by default; any role can be given it); the enforcement endpoints need {@code system:ownership}. Every plan change
 * is recorded in the audit trail and told to everyone who holds {@code plan:write}.
 * <pre>
 *   GET  /admin/subscriptions/plans                     all plans
 *   POST /admin/subscriptions/plans                     create a plan (version 1, DRAFT unless status says ACTIVE)
 *   GET  /admin/subscriptions/plans/{code}              a plan and all its versions
 *   POST /admin/subscriptions/plans/{code}/versions     new limits or prices, as a new current version
 *   PUT  /admin/subscriptions/plans/{code}/status       DRAFT, ACTIVE or ARCHIVED
 *   GET  /admin/subscriptions/users/{userId}            a user's subscription, what login sees, and its history
 *   PUT  /admin/subscriptions/users/{userId}            assign or change a user's plan, status or period end
 *   GET  /admin/subscriptions/enforcement               the enforcement mode in force
 *   PUT  /admin/subscriptions/enforcement               change it at runtime ({"mode": null} goes back to the YAML value)
 * </pre>
 * Replace the behaviour by registering your own bean that implements this interface.
 */
@RequestMapping("/admin/subscriptions")
public interface SubscriptionAdminApi extends TskAuthApi {

    record StatusRequest(String status) { }

    /** {@code periodEnd} is an ISO-8601 instant; {@code noPeriodEnd: true} removes the end date. */
    record UserRequest(String plan, String status, String periodEnd, Boolean noPeriodEnd, Boolean cancelAtPeriodEnd, String reason) { }

    record ModeRequest(String mode) { }

    @GetMapping("/plans")
    ResponseEntity<?> plans();

    @PostMapping("/plans")
    ResponseEntity<?> createPlan(@RequestBody PlanRequest body, Authentication auth);

    @GetMapping("/plans/{code}")
    ResponseEntity<?> plan(@PathVariable("code") String code);

    @PostMapping("/plans/{code}/versions")
    ResponseEntity<?> addVersion(@PathVariable("code") String code, @RequestBody PlanRequest body, Authentication auth);

    @PutMapping("/plans/{code}/status")
    ResponseEntity<?> setStatus(@PathVariable("code") String code, @RequestBody StatusRequest body, Authentication auth);

    @GetMapping("/users/{userId}")
    ResponseEntity<?> user(@PathVariable("userId") String userId);

    @PutMapping("/users/{userId}")
    ResponseEntity<?> changeUser(@PathVariable("userId") String userId, @RequestBody UserRequest body, Authentication auth);

    @GetMapping("/enforcement")
    ResponseEntity<?> enforcement();

    @PutMapping("/enforcement")
    ResponseEntity<?> setEnforcement(@RequestBody ModeRequest body, Authentication auth);
}
