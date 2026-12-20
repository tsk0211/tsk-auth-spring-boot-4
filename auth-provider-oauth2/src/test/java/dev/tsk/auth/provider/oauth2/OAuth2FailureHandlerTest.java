package dev.tsk.auth.provider.oauth2;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;

import static org.assertj.core.api.Assertions.assertThat;

class OAuth2FailureHandlerTest {

    private final OAuth2FailureHandler handler = new OAuth2FailureHandler("https://app.example");

    @Test
    void oauth2ErrorsCarryTheirStableCodeSoTheUiCanOfferTheRightNextStep() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.onAuthenticationFailure(new MockHttpServletRequest(), response,
                new OAuth2AuthenticationException(new OAuth2Error(AccountLinkPolicy.ERROR_CODE), "not linked & unverified"));

        String location = response.getRedirectedUrl();
        assertThat(location).startsWith("https://app.example/auth/callback?error=");
        assertThat(location).contains("error=not+linked+%26+unverified");
        assertThat(location).endsWith("&code=" + AccountLinkPolicy.ERROR_CODE);
    }

    @Test
    void otherFailuresStillRedirectWithoutACode() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.onAuthenticationFailure(new MockHttpServletRequest(), response, new BadCredentialsException("nope"));

        assertThat(response.getRedirectedUrl()).isEqualTo("https://app.example/auth/callback?error=nope");
    }

    @Test
    void loggingInWithNoAccountSendsThePersonToTheSignUpPage() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.onAuthenticationFailure(new MockHttpServletRequest(), response,
                new OAuth2AuthenticationException(new OAuth2Error("account_not_found"), "no account"));

        assertThat(response.getRedirectedUrl()).isEqualTo("https://app.example/auth/signup?reason=account_not_found");
    }

    @Test
    void signingUpWhenAnAccountExistsSendsThePersonToTheLoginPage() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        handler.onAuthenticationFailure(new MockHttpServletRequest(), response,
                new OAuth2AuthenticationException(new OAuth2Error("account_exists"), "exists"));

        assertThat(response.getRedirectedUrl()).isEqualTo("https://app.example/auth/login?reason=account_exists");
    }

    @Test
    void thePagesAreConfigurable() throws Exception {
        OAuth2FailureHandler custom = new OAuth2FailureHandler("https://app.example", "/sign-in", "/join");
        MockHttpServletResponse noAccount = new MockHttpServletResponse();
        MockHttpServletResponse exists = new MockHttpServletResponse();

        custom.onAuthenticationFailure(new MockHttpServletRequest(), noAccount,
                new OAuth2AuthenticationException(new OAuth2Error("account_not_found"), "x"));
        custom.onAuthenticationFailure(new MockHttpServletRequest(), exists,
                new OAuth2AuthenticationException(new OAuth2Error("account_exists"), "x"));

        assertThat(noAccount.getRedirectedUrl()).isEqualTo("https://app.example/join?reason=account_not_found");
        assertThat(exists.getRedirectedUrl()).isEqualTo("https://app.example/sign-in?reason=account_exists");
    }
}
