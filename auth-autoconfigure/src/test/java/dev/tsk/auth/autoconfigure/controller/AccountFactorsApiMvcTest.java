package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.security.AuthenticationExceptionAdvice;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.mfa.BackupCodes;
import dev.tsk.auth.core.mfa.FactorService;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.model.FactorStatus;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.security.Principal;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Through real MVC: the routes, status codes and validation declared on the {@link AccountFactorsApi}
 * interface reach the default implementation, and a foreign account id is refused on every route.
 */
class AccountFactorsApiMvcTest {

    private final Principal alice = () -> "u1";

    private FactorService factors;
    private BackupCodes backupCodes;
    private UserStore users;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        factors = mock(FactorService.class);
        backupCodes = mock(BackupCodes.class);
        users = mock(UserStore.class);
        when(factors.backupCodes()).thenReturn(backupCodes);
        mvc = MockMvcBuilders.standaloneSetup(
                        new TskAccountFactorsController(factors, users, null, mock(ClientIpExtractor.class)))
                .setControllerAdvice(new AuthenticationExceptionAdvice())
                .build();
    }

    private static Factor factor(String id, String type, boolean active) {
        Factor f = new Factor();
        f.setId(id);
        f.setUserId("u1");
        f.setType(type);
        f.setStatus(active ? FactorStatus.ACTIVE : FactorStatus.PENDING);
        f.data("secret", "never-shown");
        return f;
    }

    @Test
    void listShowsFactorsWithoutTheirData() throws Exception {
        when(factors.list("u1")).thenReturn(List.of(factor("FA1", "TOTP", true)));

        mvc.perform(get("/accounts/u1/factors").principal(alice))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.factors[0].id").value("FA1"))
                .andExpect(jsonPath("$.factors[0].type").value("TOTP"))
                .andExpect(jsonPath("$.factors[0].status").value("ACTIVE"))
                .andExpect(jsonPath("$.factors[0].data").doesNotExist())
                .andExpect(jsonPath("$.factors[0].secret").doesNotExist());
    }

    @Test
    void enrollIsValidatedThenCreated() throws Exception {
        mvc.perform(post("/accounts/u1/factors").principal(alice)
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.type").exists());
        verify(factors, never()).begin(anyString(), anyString(), any(), any());

        when(factors.begin(eq("u1"), eq("TOTP"), eq("Phone"), any()))
                .thenReturn(new FactorService.Started(factor("FA1", "TOTP", false), Map.of("secret", "ABC", "qrUri", "otpauth://x")));
        mvc.perform(post("/accounts/u1/factors").principal(alice)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"type\":\"TOTP\",\"label\":\"Phone\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.factor.id").value("FA1"))
                .andExpect(jsonPath("$.factor.status").value("PENDING"))
                .andExpect(jsonPath("$.setup.secret").value("ABC"));
    }

    @Test
    void confirmReturnsTheBackupCodesOnlyWhenThisCreatedThem() throws Exception {
        when(factors.confirm("u1", "FA1", "123456")).thenReturn(
                new FactorService.Confirmed(factor("FA1", "TOTP", true), List.of("AAAAA-11111")));
        when(factors.confirm("u1", "FA2", "123456")).thenReturn(
                new FactorService.Confirmed(factor("FA2", "EMAIL", true), null));

        mvc.perform(patch("/accounts/u1/factors/FA1").principal(alice)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"proof\":\"123456\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.backupCodes[0]").value("AAAAA-11111"));
        mvc.perform(patch("/accounts/u1/factors/FA2").principal(alice)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"proof\":\"123456\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.backupCodes").doesNotExist());
        mvc.perform(patch("/accounts/u1/factors/FA1").principal(alice)
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.proof").exists());
    }

    @Test
    void removeTakesTheStepUpCodeFromTheHeader() throws Exception {
        BaseUser user = new BaseUser();
        user.setId("u1");
        when(users.findById("u1")).thenReturn(Optional.of(user));
        when(factors.find("u1", "FA1")).thenReturn(Optional.of(factor("FA1", "TOTP", true)));
        when(factors.verifyAny(user, "123456")).thenReturn(true);

        mvc.perform(delete("/accounts/u1/factors/FA1").principal(alice))
                .andExpect(status().isBadRequest());
        mvc.perform(delete("/accounts/u1/factors/FA1").principal(alice).header("X-Step-Up-Code", "000000"))
                .andExpect(status().isUnauthorized());
        verify(factors, never()).remove(anyString(), anyString());

        mvc.perform(delete("/accounts/u1/factors/FA1").principal(alice).header("X-Step-Up-Code", "123456"))
                .andExpect(status().isNoContent());
        verify(factors).remove("u1", "FA1");
    }

    @Test
    void aStepUpChallengeIsIssuedOnlyForTheCallersActiveFactor() throws Exception {
        BaseUser user = new BaseUser();
        user.setId("u1");
        Factor email = factor("FA2", "EMAIL", true);
        when(users.findById("u1")).thenReturn(Optional.of(user));
        when(factors.find("u1", "FA2")).thenReturn(Optional.of(email));
        when(factors.find("u1", "FA9")).thenReturn(Optional.of(factor("FA9", "EMAIL", false)));
        when(factors.challenge(user, email, null)).thenReturn(Map.of("sent", true));

        mvc.perform(post("/accounts/u1/factors/FA2/challenges").principal(alice))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.challenge.sent").value(true));
        mvc.perform(post("/accounts/u1/factors/FA9/challenges").principal(alice))
                .andExpect(status().isNotFound());               // pending: not usable yet
        mvc.perform(post("/accounts/u1/factors/NOPE/challenges").principal(alice))
                .andExpect(status().isNotFound());
        mvc.perform(post("/accounts/u2/factors/FA2/challenges").principal(alice))
                .andExpect(status().isForbidden());
    }

    @Test
    void backupCodesAreReadAndReplacedAtTheirOwnPath() throws Exception {
        when(backupCodes.remaining("u1")).thenReturn(List.of("AAAAA-11111"));
        when(factors.activeFactors("u1")).thenReturn(List.of(factor("FA1", "TOTP", true)));
        BaseUser user = new BaseUser();
        user.setId("u1");
        when(users.findById("u1")).thenReturn(Optional.of(user));
        when(factors.verifyAny(user, "123456")).thenReturn(true);
        when(backupCodes.generate("u1")).thenReturn(List.of("NEWNE-W0000"));

        mvc.perform(get("/accounts/u1/backupcodes").principal(alice).header("X-Step-Up-Code", "123456"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.codes[0]").value("AAAAA-11111"));
        mvc.perform(post("/accounts/u1/backupcodes").principal(alice).header("X-Step-Up-Code", "123456"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.codes[0]").value("NEWNE-W0000"));
    }

    @Test
    void readingTheBackupCodesNeedsAStepUpCode() throws Exception {
        when(backupCodes.remaining("u1")).thenReturn(List.of("AAAAA-11111"));
        BaseUser user = new BaseUser();
        user.setId("u1");
        when(users.findById("u1")).thenReturn(Optional.of(user));
        when(factors.verifyAny(user, "123456")).thenReturn(true);

        mvc.perform(get("/accounts/u1/backupcodes").principal(alice)).andExpect(status().isBadRequest());
        mvc.perform(get("/accounts/u1/backupcodes").principal(alice).header("X-Step-Up-Code", "000000"))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/accounts/u1/backupcodes").principal(alice).header("X-Step-Up-Code", "123456"))
                .andExpect(status().isOk());
    }

    @Test
    void theFirstFactorNeedsNoCodeButAnotherOneOnAnMfaAccountDoes() throws Exception {
        BaseUser user = new BaseUser();
        user.setId("u1");
        when(users.findById("u1")).thenReturn(Optional.of(user));
        when(factors.verifyAny(user, "123456")).thenReturn(true);
        when(factors.activeFactors("u1")).thenReturn(List.of(factor("FA1", "TOTP", true)));

        String body = "{\"type\":\"SMS\",\"phone\":\"+14155550123\"}";
        mvc.perform(post("/accounts/u1/factors").principal(alice).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/accounts/u1/factors").principal(alice).contentType(MediaType.APPLICATION_JSON).content(body)
                        .header("X-Step-Up-Code", "000000"))
                .andExpect(status().isUnauthorized());
        verify(factors, never()).begin(anyString(), anyString(), any(), any());
    }

    @Test
    void anotherAccountIs403OnEveryRouteAndNoCallerIs401() throws Exception {
        mvc.perform(get("/accounts/u2/factors").principal(alice)).andExpect(status().isForbidden());
        mvc.perform(post("/accounts/u2/factors").principal(alice)
                .contentType(MediaType.APPLICATION_JSON).content("{\"type\":\"TOTP\"}")).andExpect(status().isForbidden());
        mvc.perform(patch("/accounts/u2/factors/FA1").principal(alice)
                .contentType(MediaType.APPLICATION_JSON).content("{\"proof\":\"1\"}")).andExpect(status().isForbidden());
        mvc.perform(delete("/accounts/u2/factors/FA1").principal(alice).header("X-Step-Up-Code", "1"))
                .andExpect(status().isForbidden());
        mvc.perform(get("/accounts/u2/backupcodes").principal(alice).header("X-Step-Up-Code", "1")).andExpect(status().isForbidden());
        mvc.perform(post("/accounts/u2/backupcodes").principal(alice).header("X-Step-Up-Code", "1"))
                .andExpect(status().isForbidden());

        mvc.perform(get("/accounts/u1/factors")).andExpect(status().isUnauthorized());
        verify(factors, never()).begin(anyString(), anyString(), any(), any());
        verify(factors, never()).remove(anyString(), anyString());
    }

    // ── the audit trail ───────────────────────────────────────────────────────

    private dev.tsk.auth.core.port.AuthEventPublisher events;

    private MockMvc mvcWithEvents() {
        events = mock(dev.tsk.auth.core.port.AuthEventPublisher.class);
        return MockMvcBuilders.standaloneSetup(new TskAccountFactorsController(factors, users, events, mock(ClientIpExtractor.class)))
                .setControllerAdvice(new AuthenticationExceptionAdvice()).build();
    }

    private java.util.List<dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent> published() {
        org.mockito.ArgumentCaptor<dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent> c =
                org.mockito.ArgumentCaptor.forClass(dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent.class);
        org.mockito.Mockito.verify(events, org.mockito.Mockito.atLeast(0)).publish(c.capture());
        return c.getAllValues();
    }

    @Test
    void readingTheBackupCodesIsAuditedButTheCodesAreNotInTheEvent() throws Exception {
        MockMvc audited = mvcWithEvents();
        when(backupCodes.remaining("u1")).thenReturn(List.of("AAAAA-11111", "BBBBB-22222"));
        BaseUser user = new BaseUser();
        user.setId("u1");
        when(users.findById("u1")).thenReturn(Optional.of(user));
        when(factors.verifyAny(user, "123456")).thenReturn(true);

        audited.perform(get("/accounts/u1/backupcodes").principal(alice).header("X-Step-Up-Code", "123456")).andExpect(status().isOk());

        var viewed = published().stream().filter(e -> e.type() == dev.tsk.auth.core.port.AuthEventPublisher.EventType.BACKUP_CODES_VIEWED).toList();
        assertThat(viewed).hasSize(1);
        assertThat(viewed.get(0).userId()).isEqualTo("u1");
        assertThat(viewed.get(0).metadata()).containsEntry("count", "2");
        assertThat(String.valueOf(viewed.get(0).metadata())).doesNotContain("AAAAA");
    }

    @Test
    void aWrongStepUpCodeIsAudited() throws Exception {
        MockMvc audited = mvcWithEvents();
        when(backupCodes.remaining("u1")).thenReturn(List.of("AAAAA-11111"));
        BaseUser user = new BaseUser();
        user.setId("u1");
        when(users.findById("u1")).thenReturn(Optional.of(user));
        when(factors.verifyAny(user, "000000")).thenReturn(false);

        audited.perform(get("/accounts/u1/backupcodes").principal(alice).header("X-Step-Up-Code", "000000")).andExpect(status().isUnauthorized());

        var failed = published().stream().filter(e -> e.type() == dev.tsk.auth.core.port.AuthEventPublisher.EventType.STEP_UP_FAILED).toList();
        assertThat(failed).hasSize(1);
        assertThat(failed.get(0).success()).isFalse();
        assertThat(published().stream().map(e -> e.type())).doesNotContain(dev.tsk.auth.core.port.AuthEventPublisher.EventType.BACKUP_CODES_VIEWED);
    }
}
