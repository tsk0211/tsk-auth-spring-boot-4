package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.model.ApiKey;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.List;

import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;

class ApiKeyControllerTest {

    private FakeApiKeyStore store;
    private AuthEventPublisher events;
    private MockMvc mvc;
    private UsernamePasswordAuthenticationToken alice;

    private void build(int maxKeys, List<String> allowedScopes) {
        ApiKeyService service = new ApiKeyService(store, null, maxKeys);
        mvc = MockMvcBuilders.standaloneSetup(new TskApiKeyController(service, events, allowedScopes)).build();
    }

    @BeforeEach
    void setUp() {
        store = new FakeApiKeyStore();
        events = mock(AuthEventPublisher.class);
        alice = new UsernamePasswordAuthenticationToken("alice", null, List.of());
        SecurityContextHolder.getContext().setAuthentication(alice);   // an interactive (JWT) user: no SCOPE_ authority
        build(10, List.of());
    }

    @AfterEach
    void tearDown() { SecurityContextHolder.clearContext(); }

    private String create(String body) throws Exception {
        return mvc.perform(post("/accounts/alice/apikeys").principal(alice).contentType(MediaType.APPLICATION_JSON).content(body))
                .andReturn().getResponse().getContentAsString();
    }

    private AuthEvent lastEvent(int times) {
        ArgumentCaptor<AuthEvent> c = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events, times(times)).publish(c.capture());
        return c.getAllValues().get(times - 1);
    }

    // ── create ────────────────────────────────────────────────────────────────

    @Test
    void createReturnsTheRawKeyOnceAndNeverTheHash() throws Exception {
        mvc.perform(post("/accounts/alice/apikeys").principal(alice).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"ci\",\"scopes\":[\"project:read\"],\"validityDays\":30}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.key").value(org.hamcrest.Matchers.startsWith("tsk_ak_")))
                .andExpect(jsonPath("$.name").value("ci"))
                .andExpect(jsonPath("$.scopes[0]").value("project:read"))
                .andExpect(jsonPath("$.expiresAt").exists())
                .andExpect(jsonPath("$.hashedKey").doesNotExist());

        assertThat(store.keys).hasSize(1);
        AuthEvent e = lastEvent(1);
        assertThat(e.type()).isEqualTo(EventType.API_KEY_CREATED);
        assertThat(e.userId()).isEqualTo("alice");
        assertThat(e.metadata().values()).noneMatch(v -> v.startsWith("tsk_ak_"));    // the secret never goes into an event
    }

    @Test
    void scopesAreRequiredAndStarIsTheExplicitFullAccessScope() throws Exception {
        mvc.perform(post("/accounts/alice/apikeys").principal(alice).contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"x\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/accounts/alice/apikeys").principal(alice).contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"x\",\"scopes\":[]}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/accounts/alice/apikeys").principal(alice).contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"x\",\"scopes\":[\"*\"]}"))
                .andExpect(status().isCreated());
        verifyNoInteractionsBeyondOneEvent();
    }

    private void verifyNoInteractionsBeyondOneEvent() { verify(events, times(1)).publish(any()); }

    @Test
    void invalidInputIsRejected() throws Exception {
        for (String body : List.of(
                "{\"scopes\":[\"*\"]}",                                             // no name
                "{\"name\":\" \",\"scopes\":[\"*\"]}",                              // blank name
                "{\"name\":\"" + "x".repeat(101) + "\",\"scopes\":[\"*\"]}",        // name too long
                "{\"name\":\"x\",\"scopes\":[\"has space\"]}",                      // malformed scope
                "{\"name\":\"x\",\"scopes\":[\"*\"],\"validityDays\":0}",           // validity out of range
                "{\"name\":\"x\",\"scopes\":[\"*\"],\"validityDays\":99999}")) {
            mvc.perform(post("/accounts/alice/apikeys").principal(alice).contentType(MediaType.APPLICATION_JSON).content(body))
                    .andExpect(status().isBadRequest());
        }
        assertThat(store.keys).isEmpty();
        verifyNoInteractions(events);
    }

    @Test
    void anAllowListRestrictsWhichScopesCanBeRequested() throws Exception {
        build(10, List.of("project:read", "project:write"));
        mvc.perform(post("/accounts/alice/apikeys").principal(alice).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"x\",\"scopes\":[\"project:read\"]}")).andExpect(status().isCreated());
        mvc.perform(post("/accounts/alice/apikeys").principal(alice).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"x\",\"scopes\":[\"billing:admin\"]}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("SCOPE_NOT_ALLOWED"));
        mvc.perform(post("/accounts/alice/apikeys").principal(alice).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"x\",\"scopes\":[\"*\"]}"))                       // "*" is only allowed if listed
                .andExpect(status().isBadRequest());
    }

    @Test
    void theLimitIsReportedAsA409WithTheLimit() throws Exception {
        build(2, List.of());
        create("{\"name\":\"a\",\"scopes\":[\"*\"]}");
        create("{\"name\":\"b\",\"scopes\":[\"*\"]}");
        mvc.perform(post("/accounts/alice/apikeys").principal(alice).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"c\",\"scopes\":[\"*\"]}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("API_KEY_LIMIT_REACHED"))
                .andExpect(jsonPath("$.limit").value(2));
        assertThat(store.keys).hasSize(2);
        // two creations, then the refusal: the refusal is audited as the plan limit being reached
        AuthEvent refused = lastEvent(3);
        assertThat(refused.type()).isEqualTo(EventType.SUBSCRIPTION_LIMIT_REACHED);
        assertThat(refused.success()).isFalse();
        assertThat(refused.metadata()).containsEntry("limit", "api-keys").containsEntry("max", "2");
    }

    // ── list ──────────────────────────────────────────────────────────────────

    @Test
    void listShowsOnlyMyKeysWithoutTheKeyOrItsHash() throws Exception {
        create("{\"name\":\"mine\",\"scopes\":[\"*\"]}");
        store.addActive("bobs", "bob");

        mvc.perform(get("/accounts/alice/apikeys").principal(alice))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys.length()").value(1))
                .andExpect(jsonPath("$.keys[0].name").value("mine"))
                .andExpect(jsonPath("$.keys[0].displayPrefix").exists())
                .andExpect(content().string(not(containsString("hashedKey"))))
                .andExpect(content().string(not(containsString("\"key\""))));
    }

    // ── revoke ────────────────────────────────────────────────────────────────

    @Test
    void revokingMyKeyWorksOnceAndPublishesOneEvent() throws Exception {
        create("{\"name\":\"mine\",\"scopes\":[\"*\"]}");
        String id = store.keys.keySet().iterator().next();

        mvc.perform(delete("/accounts/alice/apikeys/" + id).principal(alice)).andExpect(status().isOk());
        assertThat(store.keys.get(id).isRevoked()).isTrue();
        assertThat(lastEvent(2).type()).isEqualTo(EventType.API_KEY_REVOKED);

        mvc.perform(delete("/accounts/alice/apikeys/" + id).principal(alice)).andExpect(status().isOk());   // idempotent
        verify(events, times(2)).publish(any());                                                   // no second revoke event
    }

    @Test
    void anotherUsersKeyLooksExactlyLikeAMissingOne() throws Exception {
        store.addActive("bobs", "bob");
        mvc.perform(delete("/accounts/alice/apikeys/bobs").principal(alice)).andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("API_KEY_NOT_FOUND"));
        mvc.perform(delete("/accounts/alice/apikeys/nope").principal(alice)).andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("API_KEY_NOT_FOUND"));
        assertThat(store.keys.get("bobs").isRevoked()).isFalse();
    }

    // ── the account in the path must be the caller's own ──────────────────────

    @Test
    void anotherAccountsKeysCannotBeCreatedListedOrRevokedAndNoCallerIs401() throws Exception {
        store.addActive("bobs", "bob");
        mvc.perform(post("/accounts/bob/apikeys").principal(alice).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"x\",\"scopes\":[\"*\"]}")).andExpect(status().isForbidden());
        mvc.perform(get("/accounts/bob/apikeys").principal(alice)).andExpect(status().isForbidden());
        mvc.perform(delete("/accounts/bob/apikeys/bobs").principal(alice)).andExpect(status().isForbidden());
        mvc.perform(get("/accounts/alice/apikeys")).andExpect(status().isUnauthorized());

        assertThat(store.keys.get("bobs").isRevoked()).isFalse();
        assertThat(store.keys).hasSize(1);
    }

    // ── an API key must not manage API keys ───────────────────────────────────

    @Test
    void aRequestAuthenticatedByAnApiKeyCannotCreateListOrRevokeKeys() throws Exception {
        store.addActive("k", "alice");
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                "alice", null, List.of(new SimpleGrantedAuthority("SCOPE_*"))));

        mvc.perform(post("/accounts/alice/apikeys").principal(alice).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"mint\",\"scopes\":[\"*\"]}"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("API_KEY_NOT_ALLOWED"));
        mvc.perform(get("/accounts/alice/apikeys").principal(alice)).andExpect(status().isForbidden());
        mvc.perform(delete("/accounts/alice/apikeys/k").principal(alice)).andExpect(status().isForbidden());

        assertThat(store.keys).hasSize(1);
        assertThat(store.keys.get("k").isRevoked()).isFalse();
        verifyNoInteractions(events);
    }
}
