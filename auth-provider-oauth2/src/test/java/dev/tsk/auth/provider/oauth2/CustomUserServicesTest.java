package dev.tsk.auth.provider.oauth2;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.provider.oauth2.ExternalIdentityResolver.Profile;
import dev.tsk.auth.provider.oauth2.ExternalIdentityResolver.Resolution;
import dev.tsk.auth.provider.oauth2.mapper.GithubAttributeMapper;
import dev.tsk.auth.provider.oauth2.mapper.GoogleAttributeMapper;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The provider's profile is turned into a tsk-auth user, and the principal carries who that user is. */
class CustomUserServicesTest {

    private final ExternalIdentityResolver resolver = mock(ExternalIdentityResolver.class);

    CustomUserServicesTest() {
        BaseUser user = new BaseUser();
        user.setId("US1");
        when(resolver.resolve(any(), any(), any())).thenReturn(new Resolution(user, true));
    }

    private static ClientRegistration registration(String id, String userInfoUri, String nameAttribute) {
        ClientRegistration.Builder b = ClientRegistration.withRegistrationId(id)
                .clientId("client").clientSecret("secret")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://app/callback")
                .authorizationUri("https://idp/authorize").tokenUri("https://idp/token");
        if (userInfoUri != null) b.userInfoUri(userInfoUri).userNameAttributeName(nameAttribute);
        return b.build();
    }

    private static OAuth2AccessToken token(String... scopes) {
        return new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "at", Instant.now(),
                Instant.now().plusSeconds(60), Set.of(scopes));
    }

    @Test
    void aGithubLoginReadsCheckedEmailsWhenTheScopeAllowsIt() throws Exception {
        List<String> fetchedWith = new ArrayList<>();
        GithubEmails.Client emails = at -> {
            fetchedWith.add(at);
            return List.of(Map.of("email", "o@x.io", "verified", true, "primary", true));
        };
        try (LocalHttp idp = new LocalHttp("/user", 200, "{\"id\":42,\"login\":\"octo\"}")) {
            CustomOAuth2UserService service = new CustomOAuth2UserService(resolver, List.of(new GithubAttributeMapper()), emails);
            OAuth2User user = service.loadUser(new OAuth2UserRequest(
                    registration("github", idp.url("/user"), "id"), token("read:user", GithubEmails.SCOPE)));

            assertThat(user.getName()).isEqualTo("US1");
            assertThat((Object) user.getAttribute(OAuth2SuccessHandler.ATTR_PROVIDER)).isEqualTo("github");
            assertThat((Object) user.getAttribute(OAuth2SuccessHandler.ATTR_NEW_USER)).isEqualTo(true);
            assertThat(fetchedWith).containsExactly("at");
            ArgumentCaptor<Profile> profile = ArgumentCaptor.forClass(Profile.class);
            verify(resolver).resolve(eq("github"), profile.capture(), eq(OAuthIntent.LOGIN));
            assertThat(profile.getValue()).isEqualTo(new Profile("42", "o@x.io", "octo", null, true));
        }
    }

    @Test
    void withoutTheEmailScopeGithubIsNotAskedAndAnUnknownProviderUsesTheGenericMapper() throws Exception {
        List<String> fetchedWith = new ArrayList<>();
        GithubEmails.Client emails = at -> { fetchedWith.add(at); return List.of(); };
        try (LocalHttp idp = new LocalHttp("/user", 200, "{\"id\":42,\"sub\":\"s-9\",\"name\":\"Kay\"}")) {
            CustomOAuth2UserService service = new CustomOAuth2UserService(resolver, List.of(), emails);
            service.loadUser(new OAuth2UserRequest(registration("github", idp.url("/user"), "id"), token("read:user")));
            service.loadUser(new OAuth2UserRequest(registration("okta", idp.url("/user"), "id"), token("openid")));
            assertThat(fetchedWith).isEmpty();
            ArgumentCaptor<Profile> profile = ArgumentCaptor.forClass(Profile.class);
            verify(resolver).resolve(eq("okta"), profile.capture(), any());
            assertThat(profile.getValue().providerId()).isEqualTo("s-9");
            assertThat(new CustomOAuth2UserService(resolver, List.of())).isNotNull();
        }
    }

    @Test
    void anOidcLoginKeepsTheIdTokenAndAddsTheTskAttributes() {
        OidcIdToken idToken = new OidcIdToken("raw", Instant.now(), Instant.now().plusSeconds(60),
                Map.of("sub", "g-1", "email", "a@b.c", "email_verified", true, "name", "Ann"));
        CustomOidcUserService service = new CustomOidcUserService(resolver, List.of(new GoogleAttributeMapper()));

        OidcUser user = service.loadUser(new OidcUserRequest(registration("google", null, null), token("openid"), idToken));

        assertThat(user).isInstanceOf(CustomOidcUser.class);
        assertThat(user.getIdToken()).isSameAs(idToken);
        assertThat(user.getAttributes()).containsEntry("sub", "g-1").containsEntry(OAuth2SuccessHandler.ATTR_USER_ID, "US1");
        assertThat((Object) user.getAttribute(OAuth2SuccessHandler.ATTR_PROVIDER)).isEqualTo("google");
        assertThat((Object) user.getAttribute("email")).isEqualTo("a@b.c");
        ArgumentCaptor<Profile> profile = ArgumentCaptor.forClass(Profile.class);
        verify(resolver).resolve(eq("google"), profile.capture(), any());
        assertThat(profile.getValue()).isEqualTo(new Profile("g-1", "a@b.c", "Ann", null, true));
    }
}
