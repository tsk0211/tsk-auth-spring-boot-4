package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.controller.AccountFactorsApi;
import dev.tsk.auth.autoconfigure.controller.TskAccountFactorsController;
import dev.tsk.auth.core.api.ApiPaths;
import dev.tsk.auth.core.mfa.FactorService;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockServletContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.GenericWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.security.Principal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The base path really is applied, through Spring MVC itself, to a controller whose mappings are declared on a
 * {@link AccountFactorsApi} interface; and a different base moves it.
 */
class ApiPathPrefixTest {

    private final Principal alice = () -> "u1";

    @Configuration
    @EnableWebMvc
    static class Web {
        @Bean TskAccountFactorsController controller() {
            return new TskAccountFactorsController(mock(FactorService.class), mock(UserStore.class), null, null);
        }
    }

    private MockMvc mvcWithBase(String base) {
        GenericWebApplicationContext ctx = new GenericWebApplicationContext(new MockServletContext());
        org.springframework.context.annotation.AnnotationConfigUtils.registerAnnotationConfigProcessors(ctx);
        ctx.registerBean(Web.class);
        ctx.registerBean("prefix", ApiPathPrefixConfigurer.class, () -> new ApiPathPrefixConfigurer(ApiPaths.of(base)));
        ctx.refresh();
        return MockMvcBuilders.webAppContextSetup(ctx).build();
    }

    @Test
    void theControllerIsServedUnderTheBasePathAndNotWithout() throws Exception {
        MockMvc mvc = mvcWithBase("/v1/auth");
        mvc.perform(get("/v1/auth/accounts/u2/factors").principal(alice)).andExpect(status().isForbidden());   // routed, then refused
        mvc.perform(get("/accounts/u2/factors").principal(alice)).andExpect(status().isNotFound());
        mvc.perform(get("/auth/accounts/u2/factors").principal(alice)).andExpect(status().isNotFound());   // the old unversioned mount is gone
    }

    @Test
    void anotherBaseMovesIt() throws Exception {
        MockMvc mvc = mvcWithBase("/api/identity/v2");
        mvc.perform(get("/api/identity/v2/accounts/u2/factors").principal(alice)).andExpect(status().isForbidden());
        mvc.perform(get("/v1/auth/accounts/u2/factors").principal(alice)).andExpect(status().isNotFound());
    }

    @Test
    void theRootCanBeTheBase() throws Exception {
        mvcWithBase("/").perform(get("/accounts/u2/factors").principal(alice)).andExpect(status().isForbidden());
    }

    @Test
    void aBadBaseIsRefusedAtStartup() {
        for (String bad : new String[] {"v1/auth", "/v1/auth/", "/v1 /auth", "/v1/../auth", "/v1/{x}", "/v1/*"}) {
            assertThatThrownBy(() -> ApiPaths.of(bad)).as(bad).isInstanceOf(IllegalArgumentException.class);
        }
        assertThat(ApiPaths.of(null).base()).isEqualTo("/v1/auth");
        assertThat(ApiPaths.of("  ").base()).isEqualTo("/v1/auth");
        assertThat(ApiPaths.of("/v1/auth").path("/sessions")).isEqualTo("/v1/auth/sessions");
        assertThat(ApiPaths.of("/").path("/sessions")).isEqualTo("/sessions");
    }
}
