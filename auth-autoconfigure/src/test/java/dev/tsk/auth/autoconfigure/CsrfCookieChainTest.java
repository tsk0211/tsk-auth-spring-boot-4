package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.core.port.TskAuthFilter;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.junit.jupiter.web.SpringJUnitWebConfig;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.io.IOException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Runs the REAL tsk-auth security chain and checks that a Bearer-authenticated call keeps the XSRF-TOKEN cookie,
 * so an SPA's next token exchange still passes the double-submit check.
 */
@SpringJUnitWebConfig(CsrfCookieChainTest.Config.class)
class CsrfCookieChainTest {

    /** Signs the caller in when the request carries "Authorization: Bearer ok", the way the JWT filter does. */
    static final class BearerStub implements TskAuthFilter {
        @Override
        public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) throws IOException, ServletException {
            if ("Bearer ok".equals(((HttpServletRequest) req).getHeader("Authorization"))) {
                SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated(
                        "u1", null, AuthorityUtils.createAuthorityList("ROLE_USER")));
            }
            chain.doFilter(req, res);
        }
    }

    @Configuration
    @EnableWebMvc
    @EnableWebSecurity
    static class Config {
        @Bean
        SecurityFilterChain chain(HttpSecurity http) throws Exception {
            StaticListableBeanFactory filters = new StaticListableBeanFactory();
            filters.addBean("bearerStub", new BearerStub());
            AuthSecurityAutoConfiguration.applyCommonConfig(http, new AuthProperties(),
                    new StaticListableBeanFactory().getBeanProvider(dev.tsk.auth.autoconfigure.security.JwtAuthFilter.class),
                    filters.getBeanProvider(TskAuthFilter.class),
                    SessionCreationPolicy.STATELESS);
            return http.build();
        }

        @Bean
        Endpoints endpoints() { return new Endpoints(); }
    }

    @RestController
    static class Endpoints {
        @GetMapping("/v1/auth/accounts/u1")           String me()     { return "ok"; }
        @PostMapping("/v1/auth/sessions/{id}/tokens") String tokens() { return "ok"; }
    }

    @Autowired WebApplicationContext ctx;

    private MockMvc mvc() {
        return MockMvcBuilders.webAppContextSetup(ctx)
                .addFilters(ctx.getBean("springSecurityFilterChain", Filter.class)).build();
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void aBearerCallDoesNotClearTheXsrfCookie() throws Exception {
        MvcResult r = mvc().perform(get("/v1/auth/accounts/u1").header("Authorization", "Bearer ok")
                        .cookie(new Cookie("XSRF-TOKEN", "t1")))
                .andExpect(status().isOk()).andReturn();

        assertThat(r.getResponse().getHeaders("Set-Cookie"))
                .noneMatch(c -> c.startsWith("XSRF-TOKEN=") && c.contains("Max-Age=0"));
    }

    @Test
    void theTokenExchangeStillNeedsTheMatchingHeader() throws Exception {
        mvc().perform(post("/v1/auth/sessions/SE1/tokens").cookie(new Cookie("XSRF-TOKEN", "t1")))
                .andExpect(status().isForbidden());
        mvc().perform(post("/v1/auth/sessions/SE1/tokens").cookie(new Cookie("XSRF-TOKEN", "t1"))
                        .header("X-XSRF-TOKEN", "t1"))
                .andExpect(status().isOk());
    }
}
