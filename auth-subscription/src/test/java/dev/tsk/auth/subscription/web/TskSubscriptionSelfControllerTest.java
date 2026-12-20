package dev.tsk.auth.subscription.web;

import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.subscription.TskSubscriptionService;
import dev.tsk.auth.subscription.enforce.EnforcementMode;
import dev.tsk.auth.subscription.enforce.TskEnforcementModes;
import dev.tsk.auth.subscription.enforce.TskEnforcementPolicy;
import dev.tsk.auth.subscription.entitle.TskEntitlements;
import dev.tsk.auth.subscription.lifecycle.TskSubscriptionLifecycle;
import dev.tsk.auth.subscription.quota.TskQuotaService;
import dev.tsk.auth.subscription.store.JdbcUsageStore;
import dev.tsk.auth.subscription.support.RecordingBilling;
import dev.tsk.auth.subscription.support.RecordingNotifier;
import dev.tsk.auth.subscription.support.StoreFixture;
import dev.tsk.auth.subscription.update.TskSubscriptionUpdater;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Duration;
import java.util.List;

import static dev.tsk.auth.subscription.support.StoreFixture.NOW;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class TskSubscriptionSelfControllerTest {

    private final StoreFixture f = new StoreFixture();
    private final TskSubscriptionUpdater updates = f.updater(null);
    private final TskEnforcementModes modes = new TskEnforcementModes(EnforcementMode.ENFORCE, false, null);
    private final TskSubscriptionService port = new TskSubscriptionService(f.subscriptions, f.catalog,
            new TskEnforcementPolicy(Duration.ofDays(3), "free"), modes, null, f.clock);
    private final TskEntitlements entitlements = new TskEntitlements(port, port, f.catalog, modes, "free");
    private final RecordingBilling billing = new RecordingBilling();
    private final RecordingNotifier notices = new RecordingNotifier();
    private final MockMvc mvc = MockMvcBuilders.standaloneSetup(new TskSubscriptionSelfController(
            new TskSubscriptionLifecycle(updates, f.catalog, billing, notices, "free", null, null, f.clock), updates, port, entitlements,
            new TskQuotaService(new JdbcUsageStore(f.db.jdbc), entitlements, f.subscriptions, modes, notices, f.clock), f.catalog)).build();

    {
        f.addGatewayPlan("team", 7, 10);
    }

    private static MockHttpServletRequestBuilder as(String user, MockHttpServletRequestBuilder req, String body) {
        req = req.principal(new UsernamePasswordAuthenticationToken(user, "n/a", List.of()));
        return body == null ? req : req.contentType(MediaType.APPLICATION_JSON).content(body);
    }

    @Test
    void openPlansAreListedForEveryone() throws Exception {
        mvc.perform(get("/subscriptions/plans")).andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.code=='legacy')]").isEmpty())
                .andExpect(jsonPath("$[?(@.code=='team')].limits.trialDays").value(7));
    }

    @Test
    void theUserSeesTheirSubscriptionPlanAndUsage() throws Exception {
        mvc.perform(as("u1", get("/subscriptions/me"), null)).andExpect(status().isOk())
                .andExpect(jsonPath("$.subscription").isEmpty())
                .andExpect(jsonPath("$.effective.planId").value("free"))
                .andExpect(jsonPath("$.plan.id").value("free"))
                .andExpect(jsonPath("$.usage").isMap());
        mvc.perform(get("/subscriptions/me")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("sign_in_required"));
    }

    @Test
    void checkoutTrialPlanChangeAndCancelWorkForTheSignedInUser() throws Exception {
        mvc.perform(as("u1", post("/subscriptions/me/checkout"), "{\"plan\":\" TEAM \",\"currency\":\"INR\",\"provider\":\" \"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.url").value("https://pay.example/cs_1"));

        mvc.perform(as("u1", post("/subscriptions/me/trial"), "{\"plan\":\"team\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("TRIAL"));
        mvc.perform(as("u1", post("/subscriptions/me/trial"), "{\"plan\":\"team\"}"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("trial_used"));

        updates.apply(SubscriptionChange.forUser("u2").plan("team").status(Status.ACTIVE).periodEnd(NOW.plus(Duration.ofDays(30)))
                .provider("stripe", "sub_2").build());
        mvc.perform(as("u2", post("/subscriptions/me/plan"), "{\"plan\":\"free\",\"when\":\"period-end\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.cancelAtPeriodEnd").value(true));
        mvc.perform(as("u2", post("/subscriptions/me/plan"), "{\"plan\":\"pro\"}"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("plan_not_at_gateway"));
        mvc.perform(as("u2", post("/subscriptions/me/cancel"), "{\"atPeriodEnd\":false}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.planCode").value("free"));
        mvc.perform(as("u2", post("/subscriptions/me/cancel"), null))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("nothing_to_cancel"));
    }

    @Test
    void badRequestsAreRefusedWithAReason() throws Exception {
        mvc.perform(as("u1", post("/subscriptions/me/trial"), "{\"plan\":\" \"}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("plan is required"));
        mvc.perform(as("u1", post("/subscriptions/me/checkout"), "{\"plan\":\"gold\"}"))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.error").value("unknown_plan"));
        mvc.perform(as("u1", post("/subscriptions/me/plan"), "{\"plan\":\"team\",\"when\":\"tomorrow\"}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("when must be NOW or PERIOD_END"));
        mvc.perform(as("u1", post("/subscriptions/me/cancel"), "{}"))
                .andExpect(status().isConflict());
    }
}
