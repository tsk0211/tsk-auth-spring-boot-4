package dev.tsk.auth.provider.oauth2;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static org.assertj.core.api.Assertions.assertThat;

class OAuthIntentTest {

    @AfterEach
    void clear() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void signupIsRecognisedInTheSpellingsASiteMightUse() {
        for (String v : new String[] {"signup", "SIGNUP", "sign-up", "sign_up", "register", " signup "}) {
            assertThat(OAuthIntent.parse(v)).as(v).isEqualTo(OAuthIntent.SIGNUP);
        }
    }

    @Test
    void anythingElseIsALoginSoAStrayLinkCanNeverCreateAnAccount() {
        for (String v : new String[] {null, "", "  ", "login", "LOGIN", "anything", "signin"}) {
            assertThat(OAuthIntent.parse(v)).as(String.valueOf(v)).isEqualTo(OAuthIntent.LOGIN);
        }
    }

    @Test
    void currentReadsWhatTheCallbackLeftOnTheRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(OAuthIntent.REQUEST_ATTRIBUTE, OAuthIntent.SIGNUP);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

        assertThat(OAuthIntent.current()).isEqualTo(OAuthIntent.SIGNUP);
    }

    @Test
    void currentIsALoginWhenNothingWasLeftOrThereIsNoRequest() {
        assertThat(OAuthIntent.current()).isEqualTo(OAuthIntent.LOGIN);

        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest()));
        assertThat(OAuthIntent.current()).isEqualTo(OAuthIntent.LOGIN);
    }
}
