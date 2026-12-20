package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.model.OAuth2Client;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.OAuth2ClientStore;
import dev.tsk.auth.core.port.TokenService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The @Authorize("system:config") gate is enforced by the aspect (tested in auth-spring); these tests run
 * without it and cover what the controller itself does.
 */
class OAuthClientAdminControllerTest {

    private OAuth2ClientStore clients;
    private AuthEventPublisher events;
    private MockMvc mvc;
    private final UsernamePasswordAuthenticationToken admin = new UsernamePasswordAuthenticationToken("admin-1", null, List.of());

    @BeforeEach
    void setUp() {
        clients = mock(OAuth2ClientStore.class);
        when(clients.create(any())).thenAnswer(i -> i.getArgument(0));
        events = mock(AuthEventPublisher.class);
        ClientCredentialsService service = new ClientCredentialsService(clients, mock(TokenService.class), null);
        mvc = MockMvcBuilders.standaloneSetup(new TskOAuthClientAdminController(service, events)).build();
    }

    @Test
    void createReturnsTheSecretOnceStoresOnlyItsHashAndAssignsAnId() throws Exception {
        String body = mvc.perform(post("/admin/clients").principal(admin).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"billing-svc\",\"scopes\":[\"read\"]}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.clientId").value(org.hamcrest.Matchers.startsWith("client_")))
                .andExpect(jsonPath("$.clientSecret").value(org.hamcrest.Matchers.startsWith("secret_")))
                .andReturn().getResponse().getContentAsString();

        ArgumentCaptor<OAuth2Client> saved = ArgumentCaptor.forClass(OAuth2Client.class);
        verify(clients).create(saved.capture());
        assertThat(saved.getValue().getId()).isNotBlank();                       // JPA cannot save a client without one
        assertThat(saved.getValue().getHashedSecret()).isNotBlank().doesNotStartWith("secret_");
        assertThat(body).doesNotContain(saved.getValue().getHashedSecret());

        ArgumentCaptor<AuthEvent> e = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events).publish(e.capture());
        assertThat(e.getValue().type()).isEqualTo(EventType.OAUTH_CLIENT_CREATED);
        assertThat(e.getValue().userId()).isEqualTo("admin-1");
        assertThat(e.getValue().metadata().values()).noneMatch(v -> v.startsWith("secret_"));
    }

    @Test
    void invalidCreateRequestsAreRejected() throws Exception {
        for (String body : List.of("{\"scopes\":[\"read\"]}", "{\"name\":\"x\"}", "{\"name\":\"x\",\"scopes\":[]}",
                "{\"name\":\"x\",\"scopes\":[\"bad scope\"]}")) {
            mvc.perform(post("/admin/clients").principal(admin).contentType(MediaType.APPLICATION_JSON).content(body))
                    .andExpect(status().isBadRequest());
        }
        verify(clients, never()).create(any());
    }

    @Test
    void deactivateTurnsAKnownClientOffAndPublishesAnEvent() throws Exception {
        when(clients.findByClientId("client_abc")).thenReturn(Optional.of(new OAuth2Client()));
        mvc.perform(delete("/admin/clients/client_abc").principal(admin)).andExpect(status().isOk());
        verify(clients).deactivate("client_abc");
        ArgumentCaptor<AuthEvent> e = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events).publish(e.capture());
        assertThat(e.getValue().type()).isEqualTo(EventType.OAUTH_CLIENT_DEACTIVATED);
    }

    @Test
    void deactivatingAnUnknownClientIs404AndPublishesNothing() throws Exception {
        when(clients.findByClientId("nope")).thenReturn(Optional.empty());
        mvc.perform(delete("/admin/clients/nope").principal(admin))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("CLIENT_NOT_FOUND"));
        verify(clients, never()).deactivate(any());
        verify(events, never()).publish(any());
    }
}
