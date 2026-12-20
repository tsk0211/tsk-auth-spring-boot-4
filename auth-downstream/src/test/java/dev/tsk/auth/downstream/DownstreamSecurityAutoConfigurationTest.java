package dev.tsk.auth.downstream;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;

import static org.assertj.core.api.Assertions.assertThat;

class DownstreamSecurityAutoConfigurationTest {

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(DownstreamSecurityAutoConfiguration.class));

    @Test
    void theGatewayHeaderFilterSitsInTheDefaultSecurityChain() {
        runner.run(ctx -> {
            assertThat(ctx).hasNotFailed();
            GatewayHeaderAuthFilter filter = ctx.getBean(GatewayHeaderAuthFilter.class);
            assertThat(ctx.getBean(SecurityFilterChain.class).getFilters()).contains(filter);
        });
    }

    @Test
    void theApplicationsOwnFilterReplacesTheDefault() {
        GatewayHeaderAuthFilter own = new GatewayHeaderAuthFilter();
        runner.withBean(GatewayHeaderAuthFilter.class, () -> own).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(GatewayHeaderAuthFilter.class)).isSameAs(own);
            assertThat(ctx.getBean(SecurityFilterChain.class).getFilters()).contains(own);
        });
    }

    @Test
    void theApplicationsOwnSecurityChainReplacesTheDefault() {
        SecurityFilterChain own = new DefaultSecurityFilterChain(AnyRequestMatcher.INSTANCE);
        runner.withBean(SecurityFilterChain.class, () -> own).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBeansOfType(SecurityFilterChain.class)).containsOnlyKeys("securityFilterChain")
                    .containsValue(own);
        });
    }
}
