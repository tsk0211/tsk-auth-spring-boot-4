package dev.tsk.auth.autoconfigure;

import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.web.util.matcher.RequestMatcher;

import static org.assertj.core.api.Assertions.assertThat;

class PaymentPathsTest {

    private static boolean matches(RequestMatcher[] matchers, String method, String path) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        request.setServletPath(path);
        for (RequestMatcher m : matchers) if (m.matches(request)) return true;
        return false;
    }

    @Test
    void offByDefaultAddsNothing() {
        PaymentPaths paths = PaymentPaths.from(new MockEnvironment());
        assertThat(paths.matchers()).isEmpty();
        assertThat(matches(paths.webhookMatchers(), "POST", "/tsk/payments/webhook/razorpay")).isFalse();
        assertThat(PaymentPaths.from((org.springframework.core.env.Environment) null).enabled()).isFalse();
    }

    @Test
    void enabledJoinsTheChainAndOpensOnlyWebhookPosts() {
        PaymentPaths paths = PaymentPaths.from(new MockEnvironment().withProperty("tsk.payments.enabled", "true"));
        assertThat(paths.matchers()).containsExactly("/tsk/payments/**", "/tsk/payments/webhook/**");
        assertThat(matches(paths.webhookMatchers(), "POST", "/tsk/payments/webhook/razorpay")).isTrue();
        assertThat(matches(paths.webhookMatchers(), "GET", "/tsk/payments/webhook/razorpay")).isFalse();
        assertThat(matches(paths.webhookMatchers(), "POST", "/tsk/payments/checkout")).isFalse();
        assertThat(matches(paths.webhookMatchers(), "POST", "/tsk/payments/webhook/razorpay/extra")).isFalse();
    }

    @Test
    void customPathsAreTrimmed() {
        PaymentPaths paths = PaymentPaths.from(new MockEnvironment().withProperty("tsk.payments.enabled", "true")
                .withProperty("tsk.payments.base-path", " /shop/pay/ ").withProperty("tsk.payments.webhook.path", "/hooks/"));
        assertThat(paths.matchers()).containsExactly("/shop/pay/**", "/hooks/**");
        assertThat(matches(paths.webhookMatchers(), "POST", "/hooks/stripe")).isTrue();
    }
}
