package dev.tsk.auth.subscription.support;

import dev.tsk.auth.core.model.PlanPrice;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.subscription.renewal.BillingGateway;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** A billing gateway that records every call; {@link #paid} says until when a gateway subscription is paid. */
public final class RecordingBilling implements BillingGateway {

    public final List<String> calls = new ArrayList<>();
    public final Map<String, Instant> paid = new HashMap<>();
    public RuntimeException failure;

    @Override
    public Map<String, String> register(PlanVersion version, PlanPrice price) {
        calls.add("register " + version.code() + "@" + version.version() + " " + price.currency());
        return Map.of("stripe", "price_" + version.code() + "_" + price.currency());
    }

    @Override
    public Checkout start(String provider, String userId, String planCode, String providerPlanId, String successUrl, String cancelUrl) {
        calls.add("start " + provider + " " + userId + " " + planCode + " " + providerPlanId + " " + successUrl + " " + cancelUrl);
        return new Checkout(provider, "cs_1", "https://pay.example/cs_1");
    }

    @Override
    public void changePlan(String provider, String subscriptionRef, String providerPlanId, boolean atPeriodEnd) {
        fail();
        calls.add("change " + provider + " " + subscriptionRef + " " + providerPlanId + " " + atPeriodEnd);
    }

    @Override
    public void cancel(String provider, String subscriptionRef, boolean atPeriodEnd) {
        fail();
        calls.add("cancel " + provider + " " + subscriptionRef + " " + atPeriodEnd);
    }

    @Override
    public Optional<Instant> paidUntil(String provider, String subscriptionRef) {
        fail();
        calls.add("ask " + provider + " " + subscriptionRef);
        return Optional.ofNullable(paid.get(subscriptionRef));
    }

    @Override
    public List<String> providers() {
        return List.of("stripe", "razorpay");
    }

    private void fail() {
        if (failure != null) throw failure;
    }
}
