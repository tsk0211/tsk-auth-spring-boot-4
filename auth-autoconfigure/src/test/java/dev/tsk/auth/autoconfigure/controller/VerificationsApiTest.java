package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.port.EmailVerificationPort;
import dev.tsk.auth.core.port.EmailVerificationPort.Outcome;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class VerificationsApiTest {

    @SuppressWarnings("unchecked")
    private static MockMvc mvc(EmailVerificationPort port) {
        ObjectProvider<EmailVerificationPort> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(port);
        return MockMvcBuilders.standaloneSetup(new TskVerificationsController(provider, null)).build();
    }

    private static final String JSON = MediaType.APPLICATION_JSON_VALUE;

    @Test
    void withoutAnEmailModuleBothEndpointsAnswer503() throws Exception {
        MockMvc mvc = mvc(null);
        mvc.perform(post("/verifications/confirmations").contentType(JSON).content("{\"token\":\"t\"}"))
                .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.error").value("email_verification_unavailable"));
        mvc.perform(post("/verifications").contentType(JSON).content("{\"email\":\"a@b.com\"}"))
                .andExpect(status().isServiceUnavailable());
    }

    @Test
    void getIsNotAllowedSoMailScannersCannotBurnTheToken() throws Exception {
        EmailVerificationPort port = mock(EmailVerificationPort.class);
        mvc(port).perform(get("/verifications/confirmations?token=abc")).andExpect(status().isMethodNotAllowed());
        verify(port, never()).verifyToken(any(), any());
    }

    @Test
    void aVerifiedTokenAsksTheClientToRefreshItsToken() throws Exception {
        EmailVerificationPort port = mock(EmailVerificationPort.class);
        when(port.verifyToken(any(), any())).thenReturn(Outcome.VERIFIED);
        mvc(port).perform(post("/verifications/confirmations").contentType(JSON).content("{\"token\":\"abc\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.verified").value(true)).andExpect(jsonPath("$.refreshRequired").value(true));
    }

    @Test
    void expiredAndInvalidAreDistinguishedOnlyAsFarAsTheUserCanAct() throws Exception {
        EmailVerificationPort port = mock(EmailVerificationPort.class);
        when(port.verifyToken(any(), any())).thenReturn(Outcome.EXPIRED, Outcome.INVALID);
        MockMvc mvc = mvc(port);
        mvc.perform(post("/verifications/confirmations").contentType(JSON).content("{\"token\":\"abc\"}"))
                .andExpect(status().isGone()).andExpect(jsonPath("$.error").value("token_expired"));
        mvc.perform(post("/verifications/confirmations").contentType(JSON).content("{\"token\":\"abc\"}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_token"));
    }

    @Test
    void aCodeMustBeSixDigitsAndComeWithAnEmail() throws Exception {
        EmailVerificationPort port = mock(EmailVerificationPort.class);
        when(port.verifyCode(any(), any(), any(), any())).thenReturn(Outcome.VERIFIED);
        MockMvc mvc = mvc(port);
        mvc.perform(post("/verifications/confirmations").contentType(JSON).content("{\"email\":\"a@b.com\",\"code\":\"123456\"}")).andExpect(status().isOk());
        // letters, digits and the "-" before optional check digits are accepted (the mailer decides the exact format)
        mvc.perform(post("/verifications/confirmations").contentType(JSON).content("{\"email\":\"a@b.com\",\"code\":\"k7m3qd-4821\"}")).andExpect(status().isOk());
        mvc.perform(post("/verifications/confirmations").contentType(JSON).content("{\"email\":\"a@b.com\",\"code\":\"12!456\"}")).andExpect(status().isBadRequest());
        mvc.perform(post("/verifications/confirmations").contentType(JSON).content("{\"email\":\"a@b.com\",\"code\":\"123\"}")).andExpect(status().isBadRequest());
        mvc.perform(post("/verifications/confirmations").contentType(JSON).content("{\"email\":\"a@b.com\",\"code\":\"" + "A".repeat(30) + "\"}")).andExpect(status().isBadRequest());
        mvc.perform(post("/verifications/confirmations").contentType(JSON).content("{\"code\":\"123456\"}")).andExpect(status().isBadRequest());
        verify(port).verifyCode("a@b.com", "123456", "", "127.0.0.1");
    }

    @Test
    void theChallengeCookieIsPassedToTheCodeCheck() throws Exception {
        EmailVerificationPort port = mock(EmailVerificationPort.class);
        when(port.verifyCode(any(), any(), any(), any())).thenReturn(Outcome.VERIFIED);
        mvc(port).perform(post("/verifications/confirmations").contentType(JSON).cookie(new jakarta.servlet.http.Cookie("tsk_vh", "HANDLE-1"))
                .content("{\"email\":\"a@b.com\",\"code\":\"K7M3QD\"}")).andExpect(status().isOk());
        verify(port).verifyCode("a@b.com", "K7M3QD", "HANDLE-1", "127.0.0.1");
    }

    @Test
    void malformedRequestsAreRejectedBeforeReachingThePort() throws Exception {
        EmailVerificationPort port = mock(EmailVerificationPort.class);
        MockMvc mvc = mvc(port);
        mvc.perform(post("/verifications/confirmations").contentType(JSON)).andExpect(status().isBadRequest());
        mvc.perform(post("/verifications/confirmations").contentType(JSON).content("{}")).andExpect(status().isBadRequest());
        mvc.perform(post("/verifications/confirmations").contentType(JSON).content("{\"token\":\"" + "x".repeat(300) + "\"}")).andExpect(status().isBadRequest());
        verify(port, never()).verifyToken(any(), any());
        verify(port, never()).verifyCode(any(), any(), any(), any());
    }

    @Test
    void resendAnswersIdenticallyForEveryAddress() throws Exception {
        EmailVerificationPort port = mock(EmailVerificationPort.class);
        MockMvc mvc = mvc(port);
        String known = mvc.perform(post("/verifications").contentType(JSON).content("{\"email\":\"alice@example.com\"}"))
                .andExpect(status().isAccepted()).andReturn().getResponse().getContentAsString();
        String unknown = mvc.perform(post("/verifications").contentType(JSON).content("{\"email\":\"nobody@example.com\"}"))
                .andExpect(status().isAccepted()).andReturn().getResponse().getContentAsString();
        String garbage = mvc.perform(post("/verifications").contentType(JSON).content("{}"))
                .andExpect(status().isAccepted()).andReturn().getResponse().getContentAsString();
        org.assertj.core.api.Assertions.assertThat(known).isEqualTo(unknown).isEqualTo(garbage);
        verify(port).resend("alice@example.com", "127.0.0.1");
    }
}
