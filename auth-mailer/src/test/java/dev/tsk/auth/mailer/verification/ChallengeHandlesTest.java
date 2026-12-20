package dev.tsk.auth.mailer.verification;

import dev.tsk.auth.mailer.EmailVerificationProperties;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static org.assertj.core.api.Assertions.assertThat;

class ChallengeHandlesTest {

    private final EmailVerificationProperties props = new EmailVerificationProperties();
    private MockHttpServletRequest request = new MockHttpServletRequest();
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    @AfterEach
    void clear() {
        RequestContextHolder.resetRequestAttributes();
    }

    private void inRequest() {
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request, response));
    }

    @Test
    void theHandleGoesToTheBrowserInAnHttpOnlyCookieScopedToTheVerificationsEndpoint() {
        inRequest();
        String handle = ChallengeHandles.issue(props);
        String cookie = response.getHeader(HttpHeaders.SET_COOKIE);
        assertThat(handle).hasSizeGreaterThan(20);
        assertThat(cookie).startsWith("tsk_vh=" + handle).contains("HttpOnly").contains("SameSite=Lax")
                .contains("Path=/v1/auth/verifications").contains("Max-Age=600").doesNotContain("Secure");
    }

    @Test
    void theCookiePathFollowsTheConfiguredApiBase() {
        inRequest();
        props.getCode().setHandleCookiePath("/v1/auth/verifications");
        ChallengeHandles.issue(props);
        assertThat(response.getHeader(HttpHeaders.SET_COOKIE)).contains("Path=/v1/auth/verifications");
    }

    @Test
    void everyIssueIsDifferent() {
        inRequest();
        assertThat(ChallengeHandles.issue(props)).isNotEqualTo(ChallengeHandles.issue(props));
    }

    @Test
    void httpsAndSameSiteNoneMakeTheCookieSecure() {
        request = new MockHttpServletRequest();
        request.setSecure(true);
        inRequest();
        ChallengeHandles.issue(props);
        assertThat(response.getHeader(HttpHeaders.SET_COOKIE)).contains("Secure");

        MockHttpServletResponse second = new MockHttpServletResponse();
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest(), second));
        props.getCode().setHandleSameSite("None");
        ChallengeHandles.issue(props);
        assertThat(second.getHeader(HttpHeaders.SET_COOKIE)).contains("SameSite=None").contains("Secure");
    }

    @Test
    void noHandleWhenSwitchedOffOrThereIsNoCodeOrNoResponse() {
        inRequest();
        props.getCode().setChallengeHandle(false);
        assertThat(ChallengeHandles.issue(props)).isEmpty();
        assertThat(response.getHeader(HttpHeaders.SET_COOKIE)).isNull();

        props.getCode().setChallengeHandle(true);
        props.setMode(EmailVerificationProperties.Mode.LINK);
        assertThat(ChallengeHandles.issue(props)).isEmpty();

        props.setMode(EmailVerificationProperties.Mode.BOTH);
        RequestContextHolder.resetRequestAttributes();
        assertThat(ChallengeHandles.issue(props)).isEmpty();      // background thread / non-web caller
    }
}
