package dev.tsk.auth.autoconfigure.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.autoconfigure.registration.RegistrationService;
import dev.tsk.auth.autoconfigure.user.Member;
import dev.tsk.auth.autoconfigure.user.UserFieldBinder;
import dev.tsk.auth.autoconfigure.user.UserFields;
import dev.tsk.auth.core.account.SignInMethods;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.core.util.AuthCookies;
import jakarta.validation.Validation;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.security.Principal;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The developer's own user class through the real controllers: sign-up takes their fields, the profile shows them,
 * PATCH changes them, validation answers 400 in the usual shape, and a {@code @Sensitive} field is never read or
 * written by any of it.
 */
class CustomUserFieldsMvcTest {

    private final Principal member = () -> "U-1";
    private final Map<String, BaseUser> db = new HashMap<>();
    private UserStore users;
    private MockMvc mvc;

    private static UserFieldBinder binder(boolean rejectUnknown) {
        return new UserFieldBinder(UserFields.of(Member.class, List.of(), List.of("locked")),
                new ObjectMapper().findAndRegisterModules(), Validation.buildDefaultValidatorFactory().getValidator(), rejectUnknown);
    }

    private MockMvc mvcWith(UserFieldBinder binder) {
        users = mock(UserStore.class);
        when(users.create(any())).thenAnswer(i -> { BaseUser u = i.getArgument(0); db.put(u.getId(), u); return u; });
        when(users.save(any())).thenAnswer(i -> { BaseUser u = i.getArgument(0); db.put(u.getId(), u); return u; });
        when(users.findById(any())).thenAnswer(i -> Optional.ofNullable(db.get((String) i.getArgument(0))));

        RegistrationService registration = new RegistrationService(users, mock(CredentialStore.class),
                new IdAssigner(spec -> "U-1"), new UserType(Member.class), user -> { });
        registration.setUserFieldBinder(binder);

        AuthorizationResolver authz = mock(AuthorizationResolver.class);
        when(authz.effectiveRole(any())).thenReturn("USER");
        TskAccountController account = new TskAccountController(users, mock(CredentialStore.class), authz,
                new AuthCookies("_rf", "_sid", "/v1/auth", "/", true, "Strict", null), new SignInMethods(null, null));
        account.setUserFieldBinder(binder);

        return MockMvcBuilders.standaloneSetup(new TskRegistrationController(registration), account).build();
    }

    @BeforeEach
    void setUp() {
        db.clear();
        mvc = mvcWith(binder(false));
    }

    private static MockHttpServletRequestBuilder json(MockHttpServletRequestBuilder b, String body) {
        return b.contentType(MediaType.APPLICATION_JSON).content(body);
    }

    private static final String SIGN_UP = "{\"email\":\"a@real.org\",\"password\":\"long-password-1\","
            + "\"companyName\":\"Acme\",\"age\":30,\"tier\":\"GOLD\",\"birthDate\":\"1994-05-01\"}";

    private Member saved() {
        return (Member) db.get("U-1");
    }

    // ── sign-up ───────────────────────────────────────────────────────────────

    @Test
    void signUpStoresTheCustomFieldsOnTheDevelopersOwnClass() throws Exception {
        mvc.perform(json(post("/accounts"), SIGN_UP)).andExpect(status().isCreated());

        assertThat(saved().getCompanyName()).isEqualTo("Acme");
        assertThat(saved().getAge()).isEqualTo(30);
        assertThat(saved().getTier()).isEqualTo(Member.Tier.GOLD);
        assertThat(saved().getBirthDate()).hasToString("1994-05-01");
        assertThat(saved().getEmail()).isEqualTo("a@real.org");
    }

    @Test
    void signUpCannotSetASensitiveOrReadOnlyField() throws Exception {
        String body = SIGN_UP.replace("}", ",\"internalScore\":999,\"billingId\":\"hacked\",\"locked\":\"x\",\"status\":\"SUSPENDED\"}");

        mvc.perform(json(post("/accounts"), body)).andExpect(status().isCreated());

        assertThat(saved().getInternalScore()).isEqualTo(7);
        assertThat(saved().getBillingId()).isEqualTo("bill-1");
        assertThat(saved().getLocked()).isEqualTo("initial");
        assertThat(saved().getStatus()).isEqualTo("ACTIVE");
    }

    @Test
    void aMissingRequiredCustomFieldIs400AndNothingIsSaved() throws Exception {
        mvc.perform(json(post("/accounts"), "{\"email\":\"a@real.org\",\"password\":\"long-password-1\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.errors.companyName").exists());

        verify(users, never()).create(any());
    }

    @Test
    void aWrongTypeIs400NamingTheField() throws Exception {
        mvc.perform(json(post("/accounts"), SIGN_UP.replace("\"age\":30", "\"age\":\"thirty\"")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("must be a number"))
                .andExpect(jsonPath("$.errors.age").value("must be a number"));

        verify(users, never()).create(any());
    }

    // ── profile ───────────────────────────────────────────────────────────────

    @Test
    void theProfileShowsAllTheDevelopersFieldsAlongsideTheBaseOnesAndNeverTheSensitiveOnes() throws Exception {
        mvc.perform(json(post("/accounts"), SIGN_UP)).andExpect(status().isCreated());

        mvc.perform(get("/accounts/U-1").principal(member))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("a@real.org"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.companyName").value("Acme"))
                .andExpect(jsonPath("$.age").value(30))
                .andExpect(jsonPath("$.tier").value("GOLD"))
                .andExpect(jsonPath("$.birthDate").exists())
                .andExpect(jsonPath("$.createdVia").value("web"))
                .andExpect(jsonPath("$.locked").value("initial"))
                .andExpect(jsonPath("$.internalScore").doesNotExist())
                .andExpect(jsonPath("$.billingId").doesNotExist());
    }

    // ── PATCH ─────────────────────────────────────────────────────────────────

    @Test
    void patchChangesTheDevelopersFieldsAndTheBaseOnesTogether() throws Exception {
        mvc.perform(json(post("/accounts"), SIGN_UP)).andExpect(status().isCreated());

        mvc.perform(json(patch("/accounts/U-1").principal(member), "{\"phone\":\"123\",\"companyName\":\"NewCo\",\"visits\":4}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.companyName").value("NewCo"))
                .andExpect(jsonPath("$.visits").value(4))
                .andExpect(jsonPath("$.phoneNumber").value("123"));

        assertThat(saved().getCompanyName()).isEqualTo("NewCo");
        assertThat(saved().getAge()).as("not sent, not changed").isEqualTo(30);
    }

    @Test
    void patchCannotTouchASensitiveOrReadOnlyField() throws Exception {
        mvc.perform(json(post("/accounts"), SIGN_UP)).andExpect(status().isCreated());

        mvc.perform(json(patch("/accounts/U-1").principal(member),
                        "{\"internalScore\":1,\"billingId\":\"x\",\"locked\":\"y\",\"createdVia\":\"z\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.internalScore").doesNotExist())
                .andExpect(jsonPath("$.billingId").doesNotExist());

        assertThat(saved().getInternalScore()).isEqualTo(7);
        assertThat(saved().getBillingId()).isEqualTo("bill-1");
        assertThat(saved().getLocked()).isEqualTo("initial");
    }

    @Test
    void aBadPatchIs400AndNothingIsSaved() throws Exception {
        mvc.perform(json(post("/accounts"), SIGN_UP)).andExpect(status().isCreated());

        mvc.perform(json(patch("/accounts/U-1").principal(member), "{\"phone\":\"123\",\"companyName\":\"" + "x".repeat(30) + "\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.companyName").exists());

        assertThat(saved().getCompanyName()).isEqualTo("Acme");
        verify(users, never()).save(any());
    }

    // ── configuration ─────────────────────────────────────────────────────────

    @Test
    void withUnknownFieldsRejectedAPatchNamingASensitiveFieldIs400LikeAnyUnknownName() throws Exception {
        mvc = mvcWith(binder(true));
        mvc.perform(json(post("/accounts"), SIGN_UP)).andExpect(status().isCreated());

        mvc.perform(json(patch("/accounts/U-1").principal(member), "{\"internalScore\":1}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.internalScore").value("is not a known field"));
        assertThat(saved().getInternalScore()).isEqualTo(7);
    }

    @Test
    void whenCustomFieldsAreSwitchedOffOnlyTheBaseFieldsApply() throws Exception {
        mvc = mvcWith(UserFieldBinder.disabled(UserFields.none(Member.class)));

        mvc.perform(json(post("/accounts"), SIGN_UP)).andExpect(status().isCreated());
        assertThat(saved().getCompanyName()).as("switched off: ignored").isNull();

        mvc.perform(get("/accounts/U-1").principal(member))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.companyName").doesNotExist());
    }
}
