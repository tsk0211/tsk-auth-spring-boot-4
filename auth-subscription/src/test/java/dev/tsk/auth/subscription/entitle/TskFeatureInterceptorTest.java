package dev.tsk.auth.subscription.entitle;

import dev.tsk.auth.core.model.SubscriptionPlan;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Optional;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class TskFeatureInterceptorTest {

    @RestController
    static class Reports {
        @RequiresFeature("export")
        @GetMapping("/export") ResponseEntity<String> export() { return ResponseEntity.ok("csv"); }
        @GetMapping("/open") ResponseEntity<String> open() { return ResponseEntity.ok("open"); }
    }

    @RestController
    @RequiresFeature("sso\"admin")
    static class Admin {
        @GetMapping("/sso") ResponseEntity<String> sso() { return ResponseEntity.ok("sso"); }
    }

    private final Entitlements onlyAna = new Entitlements() {
        @Override public Optional<SubscriptionPlan> plan(String userId) { return Optional.empty(); }
        @Override public boolean has(String userId, String feature) { return "ana".equals(userId); }
        @Override public boolean permits(String userId, String feature) { return has(userId, feature); }
        @Override public long quota(String userId, String key) { return 0; }
    };

    private final MockMvc mvc = MockMvcBuilders.standaloneSetup(new Reports(), new Admin())
            .addInterceptors(new TskFeatureInterceptor(onlyAna)).build();

    private static UsernamePasswordAuthenticationToken user(String id) {
        return new UsernamePasswordAuthenticationToken(id, "n/a", List.of());
    }

    @Test
    void aUserWhosePlanHasTheFeatureGetsThrough() throws Exception {
        mvc.perform(get("/export").principal(user("ana"))).andExpect(status().isOk()).andExpect(content().string("csv"));
    }

    @Test
    void aUserWithoutItIsRefusedWithTheFeatureNamed() throws Exception {
        mvc.perform(get("/export").principal(user("bob"))).andExpect(status().isForbidden())
                .andExpect(content().json("{\"error\":\"feature_not_in_plan\",\"feature\":\"export\"}"));
        mvc.perform(get("/sso").principal(user("bob"))).andExpect(status().isForbidden())
                .andExpect(content().json("{\"feature\":\"sso\\\"admin\"}"));
    }

    @Test
    void unmarkedRoutesAndAnonymousCallsAreLeftAlone() throws Exception {
        mvc.perform(get("/open").principal(user("bob"))).andExpect(status().isOk());
        mvc.perform(get("/export")).andExpect(status().isOk());
    }

    @Test
    void handlersThatAreNotControllerMethodsAreLeftAlone() throws Exception {
        org.assertj.core.api.Assertions.assertThat(new TskFeatureInterceptor(onlyAna).preHandle(
                new org.springframework.mock.web.MockHttpServletRequest(), new org.springframework.mock.web.MockHttpServletResponse(),
                new Object())).isTrue();
    }
}
