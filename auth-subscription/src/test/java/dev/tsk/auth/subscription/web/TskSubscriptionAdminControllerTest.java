package dev.tsk.auth.subscription.web;

import dev.tsk.auth.core.port.RuntimeSettingStore;
import dev.tsk.auth.subscription.TskSubscriptionService;
import dev.tsk.auth.subscription.enforce.EnforcementMode;
import dev.tsk.auth.subscription.enforce.TskEnforcementModes;
import dev.tsk.auth.subscription.enforce.TskEnforcementPolicy;
import dev.tsk.auth.subscription.plan.TskPlanAdmin;
import dev.tsk.auth.subscription.store.JdbcRuntimeSettingStore;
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

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class TskSubscriptionAdminControllerTest {

    private final StoreFixture f = new StoreFixture();
    private final RuntimeSettingStore settings = new JdbcRuntimeSettingStore(f.db.jdbc);
    private final TskEnforcementModes modes = new TskEnforcementModes(EnforcementMode.WARN, true, settings);
    private final TskSubscriptionUpdater updater = f.updater(null);
    private final TskSubscriptionService port = new TskSubscriptionService(f.subscriptions, f.catalog,
            new TskEnforcementPolicy(Duration.ofDays(3), "free"), modes, null, f.clock);
    private final MockMvc mvc = mvc(modes);

    private MockMvc mvc(TskEnforcementModes m) {
        return MockMvcBuilders.standaloneSetup(new TskSubscriptionAdminController(
                new TskPlanAdmin(f.plans, f.catalog, f.audit, null, null, "free", f.clock), updater, f.subscriptions, port, m, 10)).build();
    }

    private static MockHttpServletRequestBuilder json(MockHttpServletRequestBuilder req, String body) {
        return req.principal(new UsernamePasswordAuthenticationToken("owner", "n/a", List.of()))
                .contentType(MediaType.APPLICATION_JSON).content(body);
    }

    @Test
    void plansAreListedCreatedVersionedAndArchived() throws Exception {
        mvc.perform(get("/admin/subscriptions/plans")).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(4));

        mvc.perform(json(post("/admin/subscriptions/plans"), """
                        {"code":"gold","name":"Gold","maxSessions":4,"prices":[{"currency":"INR","amountMinor":99900,"interval":"month"}]}"""))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.code").value("gold"))
                .andExpect(jsonPath("$.createdBy").value("owner"));
        mvc.perform(json(post("/admin/subscriptions/plans"), "{\"code\":\"gold\",\"name\":\"Gold\"}"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("plan_exists"));
        mvc.perform(json(post("/admin/subscriptions/plans"), "{\"code\":\"bad code\",\"name\":\"X\"}"))
                .andExpect(status().isBadRequest());

        mvc.perform(json(post("/admin/subscriptions/plans/gold/versions"), "{\"name\":\"Gold\",\"maxSessions\":6}"))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.version").value(2));
        mvc.perform(get("/admin/subscriptions/plans/gold"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.plan.currentVersion").value(2))
                .andExpect(jsonPath("$.versions.length()").value(2));
        mvc.perform(get("/admin/subscriptions/plans/none")).andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("unknown_plan"));

        mvc.perform(json(put("/admin/subscriptions/plans/gold/status"), "{\"status\":\" archived \"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("ARCHIVED"));
        mvc.perform(json(put("/admin/subscriptions/plans/gold/status"), "{}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("status is required"));
    }

    @Test
    void aUsersPlanIsAssignedAndShownWithWhatLoginSeesAndItsHistory() throws Exception {
        mvc.perform(json(put("/admin/subscriptions/users/u1"), """
                        {"plan":"pro","status":"active","periodEnd":"2027-01-19T00:00:00Z","cancelAtPeriodEnd":false,"reason":"support"}"""))
                .andExpect(status().isOk()).andExpect(jsonPath("$.planCode").value("pro"))
                .andExpect(jsonPath("$.planVersion").value(2));
        mvc.perform(json(put("/admin/subscriptions/users/u1"), "{\"plan\":\" \",\"noPeriodEnd\":true}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.periodEnd").doesNotExist());

        mvc.perform(get("/admin/subscriptions/users/u1")).andExpect(status().isOk())
                .andExpect(jsonPath("$.subscription.planCode").value("pro"))
                .andExpect(jsonPath("$.effective.status").value("ACTIVE"))
                .andExpect(jsonPath("$.history.length()").value(2));
        mvc.perform(get("/admin/subscriptions/users/nobody")).andExpect(status().isOk())
                .andExpect(jsonPath("$.subscription").isEmpty());
    }

    @Test
    void badUserChangesAreRefusedWithAReason() throws Exception {
        mvc.perform(json(put("/admin/subscriptions/users/u1"), "{\"plan\":\"pro\",\"periodEnd\":\"next week\"}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("periodEnd must be an ISO-8601 instant"));
        mvc.perform(json(put("/admin/subscriptions/users/u1"), "{\"plan\":\"gold\"}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("unknown plan: gold"));
        mvc.perform(json(put("/admin/subscriptions/users/u1"), "{\"plan\":\"pro\",\"status\":\"happy\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void thePlanEndpointsNeedPlanWriteAndTheModeEndpointsOwnership() throws Exception {
        for (var m : TskSubscriptionAdminController.class.getDeclaredMethods()) {
            var a = m.getAnnotation(dev.tsk.auth.spring.authorize.Authorize.class);
            if (a == null) continue;
            boolean mode = m.getName().toLowerCase().contains("enforcement");
            assertThat(a.value()).as(m.getName()).isEqualTo(mode ? "system:ownership" : "plan:write");
        }
    }

    @Test
    void theEnforcementModeCanBeReadChangedAndResetAtRuntime() throws Exception {
        mvc.perform(get("/admin/subscriptions/enforcement")).andExpect(jsonPath("$.mode").value("WARN"))
                .andExpect(jsonPath("$.overridable").value(true));
        mvc.perform(json(put("/admin/subscriptions/enforcement"), "{\"mode\":\"enforce\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.mode").value("ENFORCE"));
        mvc.perform(json(put("/admin/subscriptions/enforcement"), "{\"mode\":\"\"}"))
                .andExpect(jsonPath("$.mode").value("WARN"));

        MockMvc locked = mvc(new TskEnforcementModes(EnforcementMode.OFF, false, settings));
        locked.perform(json(put("/admin/subscriptions/enforcement"), "{\"mode\":\"WARN\"}"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("runtime_override_off"));
    }
}
