package dev.tsk.auth.autoconfigure;

import jakarta.servlet.Filter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.junit.jupiter.web.SpringJUnitWebConfig;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.util.List;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Runs the REAL tsk-auth security chain (AuthSecurityAutoConfiguration.applyCommonConfig) and checks
 * the one thing that matters about tsk.auth.security.public-paths: a configured path becomes public,
 * and doing so never opens the protected rules that come after it (first matcher wins).
 */
@SpringJUnitWebConfig(PublicPathsChainTest.Config.class)
class PublicPathsChainTest {

    @Configuration
    @EnableWebMvc
    @EnableWebSecurity
    static class Config {
        @Bean
        SecurityFilterChain chain(HttpSecurity http) throws Exception {
            AuthProperties props = new AuthProperties();
            props.getSecurity().setPublicPaths(List.of("/v1/auth/partner/callback"));
            AuthSecurityAutoConfiguration.applyCommonConfig(http, props,
                    new StaticListableBeanFactory().getBeanProvider(dev.tsk.auth.autoconfigure.security.JwtAuthFilter.class),
                    new StaticListableBeanFactory().getBeanProvider(dev.tsk.auth.core.port.TskAuthFilter.class),
                    SessionCreationPolicy.STATELESS);
            return http.build();
        }

        @Bean
        Endpoints endpoints() { return new Endpoints(); }
    }

    @RestController
    static class Endpoints {
        @GetMapping("/v1/auth/partner/callback") String partner() { return "ok"; }
        @GetMapping("/v1/auth/other-extra")      String other()   { return "ok"; }
        @GetMapping("/v1/auth/admin/users")      String admin()   { return "ok"; }
        @GetMapping("/v1/auth/accounts/u1")      String me()      { return "ok"; }
        @PostMapping("/v1/auth/sessions")        String start()   { return "ok"; }
        @GetMapping("/v1/auth/sessions")         String list()    { return "ok"; }
        @org.springframework.web.bind.annotation.DeleteMapping("/v1/auth/sessions") String endAll() { return "ok"; }
        @org.springframework.web.bind.annotation.DeleteMapping("/v1/auth/sessions/SE1") String endOne() { return "ok"; }
        @PostMapping("/v1/auth/sessions/{id}/factors")    String factor()  { return "ok"; }
        @PostMapping("/v1/auth/sessions/{id}/challenges") String chall()   { return "ok"; }
        @PostMapping("/v1/auth/sessions/{id}/tokens")     String tokens()  { return "ok"; }
        @GetMapping("/v1/auth/sessions/{id}")             String poll()    { return "ok"; }
        @PostMapping("/v1/auth/accounts")        String register(){ return "ok"; }
        @GetMapping("/v1/auth/usernames/{name}") String name()    { return "ok"; }
        @GetMapping("/v1/auth/providers")        String providers() { return "ok"; }
    }

    @Autowired WebApplicationContext ctx;

    private MockMvc mvc() {
        return MockMvcBuilders.webAppContextSetup(ctx)
                .addFilters(ctx.getBean("springSecurityFilterChain", Filter.class)).build();
    }

    @Test
    void theConfiguredPathIsPublic() throws Exception {
        mvc().perform(get("/v1/auth/partner/callback")).andExpect(status().isOk());
    }

    @Test
    void anUnconfiguredPathUnderAuthStaysProtected() throws Exception {
        mvc().perform(get("/v1/auth/other-extra")).andExpect(status().isUnauthorized());
    }

    @Test
    void protectedRulesAfterTheCustomMatcherStillApply() throws Exception {
        mvc().perform(get("/v1/auth/admin/users")).andExpect(status().isUnauthorized());
        mvc().perform(get("/v1/auth/accounts/u1")).andExpect(status().isUnauthorized());
    }

    @Test
    void builtInPublicEndpointsAreUnaffected() throws Exception {
        mvc().perform(post("/v1/auth/sessions")).andExpect(status().isOk());
    }

    @Test
    void theLoginStepsAndSignUpArePublicButSessionManagementAndAccountsAreNot() throws Exception {
        // public: start a login, answer it, switch factor, poll it, trade the cookie for a token; sign up; check a name
        mvc().perform(post("/v1/auth/sessions/ls1/factors")).andExpect(status().isOk());
        mvc().perform(post("/v1/auth/sessions/ls1/challenges")).andExpect(status().isOk());
        mvc().perform(get("/v1/auth/sessions/ls1")).andExpect(status().isOk());
        mvc().perform(post("/v1/auth/accounts")).andExpect(status().isOk());
        mvc().perform(get("/v1/auth/usernames/alice")).andExpect(status().isOk());
        mvc().perform(get("/v1/auth/providers")).andExpect(status().isOk());   // a login page needs it before anyone is signed in
        // the refresh route is the one cookie-authenticated POST: CSRF protects it, so without a token it is refused
        mvc().perform(post("/v1/auth/sessions/SE1/tokens")).andExpect(status().isForbidden());

        // protected: the list, ending sessions, and anything under an account
        mvc().perform(get("/v1/auth/sessions")).andExpect(status().isUnauthorized());
        mvc().perform(delete("/v1/auth/sessions")).andExpect(status().isUnauthorized());
        mvc().perform(delete("/v1/auth/sessions/SE1")).andExpect(status().isUnauthorized());
        mvc().perform(get("/v1/auth/accounts/u1")).andExpect(status().isUnauthorized());
    }
}
