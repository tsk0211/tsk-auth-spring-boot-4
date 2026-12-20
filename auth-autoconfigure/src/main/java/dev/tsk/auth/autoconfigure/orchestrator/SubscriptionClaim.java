package dev.tsk.auth.autoconfigure.orchestrator;

import dev.tsk.auth.core.model.SubscriptionInfo;

import java.util.HashMap;
import java.util.Map;

/** The optional "subscription" access-token claim (tsk.auth.subscription.include-in-jwt). */
final class SubscriptionClaim {

    private SubscriptionClaim() {}

    static Map<String, Object> of(SubscriptionInfo sub) {
        Map<String, Object> subClaim = new HashMap<>();
        subClaim.put("planId", sub.getPlanId());
        subClaim.put("status", sub.getStatus() != null ? sub.getStatus().name() : "NONE");
        if (sub.getExpiresAt() != null) subClaim.put("expiresAt", sub.getExpiresAt().toString());
        if (sub.getPlanVersion() > 0) subClaim.put("planVersion", sub.getPlanVersion());
        if (sub.getGraceUntil() != null) subClaim.put("graceUntil", sub.getGraceUntil().toString());
        if (sub.getWarning() != null) subClaim.put("warning", sub.getWarning());
        return subClaim;
    }
}
