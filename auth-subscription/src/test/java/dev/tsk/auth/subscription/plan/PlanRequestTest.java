package dev.tsk.auth.subscription.plan;

import dev.tsk.auth.core.model.BillingInterval;
import dev.tsk.auth.core.model.PlanPrice;
import dev.tsk.auth.core.model.SubscriptionPlan;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PlanRequestTest {

    private static PlanRequest limits(Integer maxUsers, Integer maxSessions, Integer maxApiKeys, Integer rpm, Long storage) {
        return new PlanRequest("pro", "Pro", null, maxUsers, maxSessions, maxApiKeys, null, rpm, storage, null, null, null, null, null);
    }

    @Test
    void missingNumbersMeanUnlimitedAndMissingListsAreEmpty() {
        SubscriptionPlan p = limits(null, null, null, null, null).toLimits("pro");

        assertThat(p.getMaxUsers()).isZero();
        assertThat(p.getMaxSessions()).isZero();
        assertThat(p.getMaxApiKeys()).isZero();
        assertThat(p.getRateLimitRpm()).isZero();
        assertThat(p.getStorageMb()).isZero();
        assertThat(p.getFeatures()).isEmpty();
        assertThat(limits(null, null, null, null, null).toPrices()).isEmpty();
    }

    @Test
    void negativeNumbersAndAMissingNameAreRefused() {
        assertThatThrownBy(() -> limits(-1, 0, 0, 0, 0L).toLimits("pro")).hasMessage("maxUsers must not be negative");
        assertThatThrownBy(() -> limits(0, -1, 0, 0, 0L).toLimits("pro")).hasMessage("maxSessions must not be negative");
        assertThatThrownBy(() -> limits(0, 0, -1, 0, 0L).toLimits("pro")).hasMessage("maxApiKeys must not be negative");
        assertThatThrownBy(() -> limits(0, 0, 0, -1, 0L).toLimits("pro")).hasMessage("rateLimitRpm must not be negative");
        assertThatThrownBy(() -> limits(0, 0, 0, 0, -1L).toLimits("pro")).hasMessage("storageMb must not be negative");
        assertThatThrownBy(() -> new PlanRequest("p", " ", null, null, null, null, null, null, null, null, null, null, null, null)
                .toLimits("p")).hasMessage("name is required");
        assertThatThrownBy(() -> new PlanRequest("p", null, null, null, null, null, null, null, null, null, null, null, null, null)
                .toLimits("p")).hasMessage("name is required");
    }

    @Test
    void pricesAreReadOnePerCurrency() {
        PlanRequest req = new PlanRequest("p", "P", null, null, null, null, null, null, null, null, List.of(
                new PlanRequest.Price("usd", 999L, " one-time ", null),
                new PlanRequest.Price("INR", 49_900L, "year", 2)), null, null, null);

        List<PlanPrice> prices = req.toPrices();

        assertThat(prices).extracting(PlanPrice::currency).containsExactly("USD", "INR");
        assertThat(prices.get(0).interval()).isEqualTo(BillingInterval.ONE_TIME);
        assertThat(prices.get(1).intervalCount()).isEqualTo(2);
    }

    @Test
    void badPricesAreRefused() {
        assertThatThrownBy(() -> priced(new PlanRequest.Price("INR", null, "month", 1))).hasMessage("price amountMinor is required");
        assertThatThrownBy(() -> priced(new PlanRequest.Price("INR", 100L, null, 1))).hasMessage("price interval is required");
        assertThatThrownBy(() -> priced(new PlanRequest.Price("INR", 100L, "fortnight", 1))).hasMessage("unknown interval: fortnight");
        assertThatThrownBy(() -> priced(new PlanRequest.Price("INR", 100L, "month", 1), new PlanRequest.Price("inr", 200L, "year", 1)))
                .hasMessage("one price per currency");
    }

    private static List<PlanPrice> priced(PlanRequest.Price... prices) {
        return new PlanRequest("p", "P", null, null, null, null, null, null, null, null, List.of(prices), null, null, null).toPrices();
    }

    @Test
    void quotasAndTheTrialAreReadAndChecked() {
        PlanRequest r = new PlanRequest("p", "P", null, null, null, null, null, null, null, null, null, null,
                java.util.Map.of(" api-calls ", 1000L, "exports", 0L), 14);
        var limits = r.toLimits("p");
        org.assertj.core.api.Assertions.assertThat(limits.getQuotas()).containsEntry("api-calls", 1000L).containsEntry("exports", 0L);
        org.assertj.core.api.Assertions.assertThat(limits.quota("api-calls")).isEqualTo(1000);
        org.assertj.core.api.Assertions.assertThat(limits.quota("none")).isZero();
        org.assertj.core.api.Assertions.assertThat(limits.quota(null)).isZero();
        org.assertj.core.api.Assertions.assertThat(limits.getTrialDays()).isEqualTo(14);

        java.util.Map<String, Long> blank = new java.util.HashMap<>();
        blank.put(" ", 1L);
        java.util.Map<String, Long> negative = java.util.Map.of("x", -1L);
        java.util.Map<String, Long> missing = new java.util.HashMap<>();
        missing.put("x", null);
        for (var bad : java.util.List.of(blank, negative, missing)) {
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> new PlanRequest("p", "P", null, null, null, null, null, null, null,
                    null, null, null, bad, null).toLimits("p")).isInstanceOf(IllegalArgumentException.class);
        }
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> new PlanRequest("p", "P", null, null, null, null, null, null, null,
                null, null, null, null, -1).toLimits("p")).hasMessage("trialDays must not be negative");
    }
}
