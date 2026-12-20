package dev.tsk.auth.subscription.store;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.PlanPrice;
import dev.tsk.auth.core.model.SubscriptionPlan;

import java.util.List;

/** Writes a plan version's limits and prices as JSON text for the JDBC table, and reads them back. */
final class PlanJson {

    private static final TypeReference<List<PlanPrice>> PRICES = new TypeReference<>() { };

    private final ObjectMapper mapper;

    PlanJson(ObjectMapper mapper) {
        this.mapper = mapper.copy().disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
    }

    String write(Object value) {
        try {
            return mapper.writeValueAsString(value);
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("could not write plan as JSON", e);
        }
    }

    SubscriptionPlan limits(String json) {
        try {
            return mapper.readValue(json, SubscriptionPlan.class);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("stored plan limits are not valid JSON", e);
        }
    }

    List<PlanPrice> prices(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return mapper.readValue(json, PRICES);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("stored plan prices are not valid JSON", e);
        }
    }
}
