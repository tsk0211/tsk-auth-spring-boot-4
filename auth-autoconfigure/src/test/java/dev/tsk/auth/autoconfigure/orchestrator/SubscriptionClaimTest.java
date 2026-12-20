package dev.tsk.auth.autoconfigure.orchestrator;

import dev.tsk.auth.core.model.SubscriptionInfo;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

/** The subscription claim in the access token carries only what is set. */
class SubscriptionClaimTest {

    @Test
    void optionalPartsAppearOnlyWhenSet() {
        SubscriptionInfo bare = new SubscriptionInfo("u1", "free", null, null);
        assertThat(SubscriptionClaim.of(bare)).containsOnlyKeys("planId", "status").containsEntry("status", "NONE");

        SubscriptionInfo full = new SubscriptionInfo("u1", "pro", SubscriptionInfo.Status.PAST_DUE, Instant.EPOCH);
        full.setExpiresAt(Instant.EPOCH);
        full.setPlanVersion(2);
        full.setGraceUntil(Instant.EPOCH.plusSeconds(60));
        full.setWarning("payment_failed");
        assertThat(SubscriptionClaim.of(full)).containsEntry("status", "PAST_DUE").containsEntry("planVersion", 2)
                .containsEntry("expiresAt", "1970-01-01T00:00:00Z").containsEntry("graceUntil", "1970-01-01T00:01:00Z")
                .containsEntry("warning", "payment_failed");
    }
}
