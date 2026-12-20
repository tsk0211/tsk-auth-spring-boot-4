package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.autoconfigure.orchestrator.AuthOrchestrator;
import dev.tsk.auth.autoconfigure.registration.RegistrationService;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.Policy;
import dev.tsk.auth.core.authz.abac.ConditionRegistry;
import dev.tsk.auth.core.authz.engine.PolicySimulator;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.security.Principal;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The events each action publishes (ISSUE: "security events never published"). One place for the sites that
 * used to publish nothing: profile / credentials / PIN / MFA / sessions / registration / password-reset request /
 * policy changes. For each: the success path publishes exactly the right event, and a failed or rejected action
 * publishes nothing.
 */
class EventSitesTest {

    private static final BCryptPasswordEncoder ENCODER = new BCryptPasswordEncoder(4);

    /** In-memory credential store so the real hashing/lookup flow runs. */
    static class MemCredentials implements CredentialStore {
        final Map<String, UserCredential> byUser = new HashMap<>();
        @Override public Optional<UserCredential> findByUserId(String id) { return Optional.ofNullable(byUser.get(id)); }
        @Override public Optional<UserCredential> findByResetTokenHash(String h) { return Optional.empty(); }
        @Override public UserCredential save(UserCredential c) { byUser.put(c.getUserId(), c); return c; }
        @Override public void deleteByUserId(String id) { byUser.remove(id); }
    }

    private AuthEventPublisher events;
    private final Principal alice = () -> "u1";
    private MockHttpServletRequest request;

    @BeforeEach
    void setUp() {
        events = mock(AuthEventPublisher.class);
        request = new MockHttpServletRequest();
        request.addHeader("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0");
        request.setRemoteAddr("10.1.1.1");
    }

    private List<AuthEvent> published() {
        ArgumentCaptor<AuthEvent> c = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events, org.mockito.Mockito.atLeast(0)).publish(c.capture());
        return c.getAllValues();
    }

    private List<EventType> types() { return published().stream().map(AuthEvent::type).toList(); }

    // ═══ TskAccountController ═══════════════════════════════════════════════════════

    private UserStore users;
    private MemCredentials credentials;
    private static AccountApi.DeleteAccountRequest deleteWith(String password) {
        AccountApi.DeleteAccountRequest body = new AccountApi.DeleteAccountRequest();
        body.setPassword(password);
        return body;
    }

    private TskAccountController userController(boolean withEvents) {
        users = mock(UserStore.class);
        credentials = new MemCredentials();
        BaseUser u = new BaseUser();
        u.setId("u1");
        u.setEmail("u1@x.com");
        when(users.findById("u1")).thenReturn(Optional.of(u));
        when(users.save(any())).thenAnswer(i -> i.getArgument(0));
        ClientIpExtractor ips = mock(ClientIpExtractor.class);
        when(ips.extract(any())).thenReturn("10.1.1.1");
        return withEvents
                ? new TskAccountController(users, credentials, mock(AuthorizationResolver.class), new dev.tsk.auth.core.util.AuthCookies("_rf", "_sid", "/v1/auth", "/", true, "Strict", null), new dev.tsk.auth.core.account.SignInMethods(null, null), events, ips)
                : new TskAccountController(users, credentials, mock(AuthorizationResolver.class), new dev.tsk.auth.core.util.AuthCookies("_rf", "_sid", "/v1/auth", "/", true, "Strict", null), new dev.tsk.auth.core.account.SignInMethods(null, null));
    }

    private UserCredential credentialWithPassword(String password, String pin) {
        UserCredential c = new UserCredential("u1");
        c.setPasswordHash(ENCODER.encode(password));
        if (pin != null) c.setPinHash(ENCODER.encode(pin));
        credentials.save(c);
        return c;
    }

    private static AccountApi.ChangePasswordRequest change(String current, String next) {
        AccountApi.ChangePasswordRequest r = new AccountApi.ChangePasswordRequest();
        r.setCurrentPassword(current);
        r.setNewPassword(next);
        return r;
    }

    @Test
    void changingThePasswordPublishesPasswordChangedWithTheClientAddress() {
        TskAccountController c = userController(true);
        credentialWithPassword("old-password-1", null);
        // the controller hashes at cost 12 and checks against our cost-4 hash — both are standard bcrypt, matches() reads the cost from the hash

        var resp = c.changePassword("u1", change("old-password-1", "new-password-1"), alice, request);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(published()).hasSize(1);
        AuthEvent e = published().get(0);
        assertThat(e.type()).isEqualTo(EventType.PASSWORD_CHANGED);
        assertThat(e.userId()).isEqualTo("u1");
        assertThat(e.ipAddress()).isEqualTo("10.1.1.1");
        assertThat(e.metadata().values()).noneMatch(v -> v.contains("password"));   // no secrets in events
    }

    @Test
    void aWrongCurrentPasswordPublishesNothing() {
        TskAccountController c = userController(true);
        credentialWithPassword("old-password-1", null);
        var resp = c.changePassword("u1", change("WRONG", "new-password-1"), alice, request);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        verify(events, never()).publish(any());
    }

    @Test
    void settingUpCredentialsPublishesPasswordSetAndPinSetWhenAPinIsGiven() {
        TskAccountController c = userController(true);
        // a first password needs a current second-factor code (see AccountStepUp#confirm)
        dev.tsk.auth.core.mfa.FactorService factorService = mock(dev.tsk.auth.core.mfa.FactorService.class);
        when(factorService.activeFactors("u1")).thenReturn(java.util.List.of(new dev.tsk.auth.core.model.Factor()));
        when(factorService.verifyAny(any(), eq("123456"))).thenReturn(true);
        request.addHeader("X-Step-Up-Code", "123456");
        c.setFactorService(() -> factorService);
        AccountApi.SetupCredentialRequest r = new AccountApi.SetupCredentialRequest();
        r.setPassword("brand-new-pass-1");
        assertThat(c.setUpCredentials("u1", r, alice, request).getStatusCode()).isEqualTo(HttpStatus.CREATED);
        assertThat(types()).containsExactly(EventType.PASSWORD_SET);

        TskAccountController c2 = userController(true);
        events = mock(AuthEventPublisher.class);
        c2 = new TskAccountController(users, credentials, mock(AuthorizationResolver.class), new dev.tsk.auth.core.util.AuthCookies("_rf", "_sid", "/v1/auth", "/", true, "Strict", null), new dev.tsk.auth.core.account.SignInMethods(null, null), events, mock(ClientIpExtractor.class));
        credentials.byUser.clear();
        c2.setFactorService(() -> factorService);
        AccountApi.SetupCredentialRequest withPin = new AccountApi.SetupCredentialRequest();
        withPin.setPassword("brand-new-pass-1");
        withPin.setPin("1234");
        c2.setUpCredentials("u1", withPin, alice, request);
        assertThat(types()).containsExactly(EventType.PASSWORD_SET, EventType.PIN_SET);
    }

    @Test
    void settingUpCredentialsWhenAPasswordExistsIsRejectedWithoutAnEvent() {
        TskAccountController c = userController(true);
        credentialWithPassword("already-set-1", null);
        AccountApi.SetupCredentialRequest r = new AccountApi.SetupCredentialRequest();
        r.setPassword("another-pass-1");
        assertThat(c.setUpCredentials("u1", r, alice, request).getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        verify(events, never()).publish(any());
    }

    @Test
    void aFirstPinIsPinSetAndALaterChangeIsPinChanged() {
        TskAccountController c = userController(true);
        AccountApi.ChangePinRequest first = new AccountApi.ChangePinRequest();
        first.setNewPin("1234");
        c.changePin("u1", first, alice, request);
        assertThat(types()).containsExactly(EventType.PIN_SET);

        AccountApi.ChangePinRequest second = new AccountApi.ChangePinRequest();
        second.setCurrentPin("1234");
        second.setNewPin("5678");
        c.changePin("u1", second, alice, request);
        assertThat(types()).containsExactly(EventType.PIN_SET, EventType.PIN_CHANGED);
    }

    @Test
    void aWrongCurrentPinPublishesNothing() {
        TskAccountController c = userController(true);
        credentialWithPassword("pw-pw-pw-1", "1234");
        AccountApi.ChangePinRequest r = new AccountApi.ChangePinRequest();
        r.setCurrentPin("0000");
        r.setNewPin("5678");
        assertThat(c.changePin("u1", r, alice, request).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        verify(events, never()).publish(any());
    }

    @Test
    void profileChangedIsPublishedOnlyWhenSomethingActuallyChanged() {
        TskAccountController c = userController(true);
        AccountApi.UpdateProfileRequest r = new AccountApi.UpdateProfileRequest();
        r.setPhone("+911234567890");
        c.update("u1", r, alice, request);
        assertThat(published()).hasSize(1);
        assertThat(published().get(0).type()).isEqualTo(EventType.PROFILE_CHANGED);
        assertThat(published().get(0).metadata()).containsEntry("fields", "phone");

        // same phone again: no change, no event
        BaseUser withPhone = users.findById("u1").orElseThrow();
        assertThat(withPhone.getPhoneNumber()).isEqualTo("+911234567890");
        c.update("u1", r, alice, request);
        assertThat(published()).hasSize(1);
    }

    @Test
    void deletingTheAccountPublishesUserDeleted() {
        TskAccountController c = userController(true);
        credentialWithPassword("old-password-1", null);
        c.delete("u1", deleteWith("old-password-1"), alice, new MockHttpServletResponse(), request);
        assertThat(published()).hasSize(1);
        assertThat(published().get(0).type()).isEqualTo(EventType.USER_DELETED);
        assertThat(published().get(0).metadata()).containsEntry("self", "true");
    }

    @Test
    void deletingAnAccountThatDoesNotExistPublishesNothing() {
        TskAccountController c = userController(true);
        credentialWithPassword("old-password-1", null);
        when(users.findById("u1")).thenReturn(Optional.empty());
        c.delete("u1", deleteWith("old-password-1"), alice, new MockHttpServletResponse(), request);
        verify(events, never()).publish(any());
    }

    @Test
    void aFailingPublisherDoesNotFailTheRequest() {
        TskAccountController c = userController(true);
        doThrow(new IllegalStateException("bus down")).when(events).publish(any());
        credentialWithPassword("old-password-1", null);
        assertThat(c.changePassword("u1", change("old-password-1", "new-password-1"), alice, request).getStatusCode())
                .isEqualTo(HttpStatus.OK);
    }

    @Test
    void theOlderConstructorStillWorksAndSimplyPublishesNothing() {
        TskAccountController c = userController(false);
        credentialWithPassword("old-password-1", null);
        assertThat(c.changePassword("u1", change("old-password-1", "new-password-1"), alice, request).getStatusCode())
                .isEqualTo(HttpStatus.OK);
    }

    // ═══ TskAccountFactorsController ══════════════════════════════════════

    private dev.tsk.auth.core.mfa.FactorService factorService;
    private dev.tsk.auth.core.mfa.BackupCodes backupCodes;
    private UserStore factorUsers;

    private TskAccountFactorsController factorsController() {
        factorService = mock(dev.tsk.auth.core.mfa.FactorService.class);
        backupCodes = mock(dev.tsk.auth.core.mfa.BackupCodes.class);
        when(factorService.backupCodes()).thenReturn(backupCodes);
        factorUsers = mock(UserStore.class);
        return new TskAccountFactorsController(factorService, factorUsers, events, mock(ClientIpExtractor.class));
    }

    private static dev.tsk.auth.core.model.Factor factor(String id, String type, boolean active) {
        dev.tsk.auth.core.model.Factor f = new dev.tsk.auth.core.model.Factor();
        f.setId(id);
        f.setUserId("u1");
        f.setType(type);
        f.setStatus(active ? dev.tsk.auth.core.model.FactorStatus.ACTIVE : dev.tsk.auth.core.model.FactorStatus.PENDING);
        return f;
    }

    private static FactorConfirmRequest proof(String p) {
        FactorConfirmRequest r = new FactorConfirmRequest();
        r.setProof(p);
        return r;
    }

    private BaseUser mfaUser() {
        BaseUser u = new BaseUser();
        u.setId("u1");
        u.setMfaEnabled(true);
        when(factorUsers.findById("u1")).thenReturn(Optional.of(u));
        return u;
    }

    @Test
    void confirmingAFactorPublishesMfaEnrolledWithoutTheCodes() {
        TskAccountFactorsController c = factorsController();
        when(factorService.confirm("u1", "FA1", "123456")).thenReturn(
                new dev.tsk.auth.core.mfa.FactorService.Confirmed(factor("FA1", "TOTP", true), List.of("AAAAA-11111")));

        assertThat(c.confirm("u1", "FA1", proof("123456"), alice, request).getStatusCode()).isEqualTo(HttpStatus.OK);

        assertThat(types()).containsExactly(EventType.MFA_ENROLLED);
        assertThat(published().get(0).metadata().values()).noneMatch(v -> v.contains("AAAAA"));
    }

    @Test
    void aWrongProofPublishesNothing() {
        TskAccountFactorsController c = factorsController();
        when(factorService.confirm(anyString(), anyString(), anyString())).thenThrow(
                new dev.tsk.auth.core.mfa.FactorException(dev.tsk.auth.core.mfa.FactorException.Reason.INVALID_PROOF, "Invalid code"));

        assertThat(c.confirm("u1", "FA1", proof("000000"), alice, request).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        verify(events, never()).publish(any());
    }

    @Test
    void removingAnActiveFactorNeedsAValidStepUpCodeAndPublishesMfaRemoved() {
        TskAccountFactorsController c = factorsController();
        BaseUser user = mfaUser();
        when(factorService.find("u1", "FA1")).thenReturn(Optional.of(factor("FA1", "TOTP", true)));

        when(factorService.verifyAny(user, "bad")).thenReturn(false);
        assertThat(c.remove("u1", "FA1", "bad", alice, request).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(c.remove("u1", "FA1", null, alice, request).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        // a wrong code is audited as a failed step-up (the missing one is only a 400); nothing was removed
        assertThat(types()).containsExactly(EventType.STEP_UP_FAILED);
        assertThat(published().get(0).success()).isFalse();
        org.mockito.Mockito.clearInvocations(events);
        verify(factorService, never()).remove(anyString(), anyString());

        when(factorService.verifyAny(user, "123456")).thenReturn(true);
        assertThat(c.remove("u1", "FA1", "123456", alice, request).getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(types()).containsExactly(EventType.MFA_REMOVED);
        verify(factorService).remove("u1", "FA1");
    }

    @Test
    void cancellingAPendingFactorNeedsNoCodeAndPublishesNothing() {
        TskAccountFactorsController c = factorsController();
        when(factorService.find("u1", "FA9")).thenReturn(Optional.of(factor("FA9", "TOTP", false)));

        assertThat(c.remove("u1", "FA9", null, alice, request).getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
        verify(factorService).remove("u1", "FA9");
        verify(events, never()).publish(any());
    }

    @Test
    void newBackupCodesNeedStepUpAndPublishBackupCodesRegeneratedWithoutTheCodes() {
        TskAccountFactorsController c = factorsController();
        BaseUser user = mfaUser();
        when(factorService.activeFactors("u1")).thenReturn(List.of(factor("FA1", "TOTP", true)));
        when(backupCodes.generate("u1")).thenReturn(List.of("N-1", "N-2"));

        when(factorService.verifyAny(user, "bad")).thenReturn(false);
        assertThat(c.newBackupCodes("u1", "bad", alice, request).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(types()).containsExactly(EventType.STEP_UP_FAILED);   // the wrong code is audited, nothing was regenerated
        org.mockito.Mockito.clearInvocations(events);

        when(factorService.verifyAny(user, "123456")).thenReturn(true);
        assertThat(c.newBackupCodes("u1", "123456", alice, request).getStatusCode()).isEqualTo(HttpStatus.CREATED);
        assertThat(types()).containsExactly(EventType.BACKUP_CODES_REGENERATED);
        assertThat(published().get(0).metadata().values()).noneMatch(v -> v.contains("N-1"));   // codes never go into events
    }

    @Test
    void anotherUsersAccountIsForbiddenOnEveryRoute() {
        TskAccountFactorsController c = factorsController();
        assertThat(c.list("someone-else", alice).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(c.enroll("someone-else", new FactorEnrollRequest(), alice, request).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(c.confirm("someone-else", "FA1", proof("1"), alice, request).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(c.remove("someone-else", "FA1", "1", alice, request).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(c.backupCodes("someone-else", null, alice).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(c.newBackupCodes("someone-else", "1", alice, request).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(c.list("u1", null).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        verify(events, never()).publish(any());
    }

    // ═══ TskRecoveriesController ═════════════════════════════════════════════

    @SuppressWarnings("unchecked")
    private TskRecoveriesController forgotController(UserStore userStore, CredentialStore credStore) {
        ObjectProvider<AuthNotificationPort> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable(any())).thenReturn(mock(AuthNotificationPort.class));
        AttemptTracker tracker = mock(AttemptTracker.class);
        return new TskRecoveriesController(userStore, credStore, mock(SessionStore.class), tracker, events,
                provider, "https://app.example.com", 15);
    }

    @Test
    void aResetRequestForARealAccountPublishesPasswordResetRequestedButAnUnknownEmailDoesNot() {
        UserStore userStore = mock(UserStore.class);
        BaseUser u = new BaseUser();
        u.setId("u1");
        u.setEmail("u1@x.com");
        when(userStore.findByEmail("u1@x.com")).thenReturn(Optional.of(u));
        when(userStore.findByEmail("nobody@x.com")).thenReturn(Optional.empty());
        TskRecoveriesController c = forgotController(userStore, new MemCredentials());

        var known = c.start(new RecoveriesApi.StartRecoveryRequest("u1@x.com"));
        var unknown = c.start(new RecoveriesApi.StartRecoveryRequest("nobody@x.com"));

        assertThat(types()).containsExactly(EventType.PASSWORD_RESET_REQUESTED);
        assertThat(published().get(0).userId()).isEqualTo("u1");
        assertThat(known.getStatusCode()).isEqualTo(unknown.getStatusCode());        // the caller can't tell them apart
        assertThat(known.getBody()).isEqualTo(unknown.getBody());
    }

    // ═══ TskPolicyAdminController ════════════════════════════════════════════════

    private static PolicyAdminApi.StatusRequest status(String value) {
        PolicyAdminApi.StatusRequest r = new PolicyAdminApi.StatusRequest();
        r.setStatus(value);
        return r;
    }

    @Test
    void anythingButActiveOrDisabledIsNotAMoveAndPublishesNothing() {
        TskPolicyAdminController c = new TskPolicyAdminController(mock(PolicyPort.class), mock(PolicySimulator.class),
                new ConditionRegistry(), events);
        var admin = new UsernamePasswordAuthenticationToken("admin-1", null, List.of());
        assertThat(c.setStatus("p1", status("DEPRECATED"), admin).getStatusCode()).isEqualTo(HttpStatus.UNPROCESSABLE_ENTITY);
        assertThat(c.setStatus("p1", status(""), admin).getStatusCode()).isEqualTo(HttpStatus.UNPROCESSABLE_ENTITY);
        verify(events, never()).publish(any());
    }

    @Test
    void publishingAndDisablingAPolicyPublishEventsAttributedToTheAdmin() {
        PolicyPort port = mock(PolicyPort.class);
        Policy p = new Policy("p1", "tenant-match", 2, Policy.ACTIVE, new Permission("project", "read"), "VIEWER", List.of("a == b"));
        when(port.publish("p1", "admin-1")).thenReturn(p);
        when(port.disable("p1", "admin-1")).thenReturn(new Policy("p1", "tenant-match", 2, Policy.DISABLED,
                new Permission("project", "read"), "VIEWER", List.of("a == b")));
        TskPolicyAdminController c = new TskPolicyAdminController(port, mock(PolicySimulator.class), new ConditionRegistry(), events);
        var admin = new UsernamePasswordAuthenticationToken("admin-1", null, List.of());

        c.setStatus("p1", status("ACTIVE"), admin);
        c.setStatus("p1", status("DISABLED"), admin);

        assertThat(types()).containsExactly(EventType.POLICY_PUBLISHED, EventType.POLICY_DISABLED);
        assertThat(published().get(0).userId()).isEqualTo("admin-1");
        assertThat(published().get(0).metadata()).containsEntry("policyKey", "tenant-match").containsEntry("version", "2");
    }

    @Test
    void anUnknownPolicyPublishesNothing() {
        PolicyPort port = mock(PolicyPort.class);
        when(port.publish(anyString(), any())).thenThrow(new NoSuchElementException("nope"));
        TskPolicyAdminController c = new TskPolicyAdminController(port, mock(PolicySimulator.class), new ConditionRegistry(), events);
        assertThat(c.setStatus("missing", status("ACTIVE"), new UsernamePasswordAuthenticationToken("admin-1", null, List.of())).getStatusCode())
                .isEqualTo(HttpStatus.NOT_FOUND);
        verify(events, never()).publish(any());
    }

    // ═══ RegistrationService ══════════════════════════════════════════════════

    private RegistrationService registration(boolean withEvents, dev.tsk.auth.core.port.PostRegistrationHook hook) {
        UserStore userStore = mock(UserStore.class);
        when(userStore.existsByEmail("taken@x.com")).thenReturn(true);
        when(userStore.create(any())).thenAnswer(i -> i.getArgument(0));
        CredentialStore credStore = mock(CredentialStore.class);
        return withEvents
                ? new RegistrationService(userStore, credStore, new dev.tsk.auth.core.id.IdAssigner(spec -> "U-NEW"), new dev.tsk.auth.core.user.UserType(dev.tsk.auth.core.model.BaseUser.class), hook, events)
                : new RegistrationService(userStore, credStore, new dev.tsk.auth.core.id.IdAssigner(spec -> "U-NEW"), new dev.tsk.auth.core.user.UserType(dev.tsk.auth.core.model.BaseUser.class), hook);
    }

    @Test
    void registeringPublishesUserCreatedNotSignup() {
        registration(true, user -> {}).register("new@x.com", null, "long-enough-1", null);
        assertThat(types()).containsExactly(EventType.USER_CREATED);
        assertThat(published().get(0).userId()).isEqualTo("U-NEW");
    }

    @Test
    void aRejectedRegistrationPublishesNothing() {
        RegistrationService service = registration(true, user -> {});
        assertThatThrownBy(() -> service.register("taken@x.com", null, "long-enough-1", null))
                .isInstanceOf(RegistrationService.RegistrationException.class);
        verify(events, never()).publish(any());
    }

    @Test
    void ifThePostRegistrationHookFailsNoUserCreatedEventIsPublished() {
        RegistrationService service = registration(true, user -> { throw new IllegalStateException("hook failed"); });
        assertThatThrownBy(() -> service.register("new@x.com", null, "long-enough-1", null))
                .isInstanceOf(IllegalStateException.class);
        verify(events, never()).publish(any());
    }

    @Test
    void theOlderConstructorStillRegistersWithoutEvents() {
        assertThat(registration(false, user -> {}).register("new@x.com", null, "long-enough-1", null).getId()).isEqualTo("U-NEW");
    }

    // ═══ AuthOrchestrator: session events ═════════════════════════════════════

    private AuthOrchestrator orchestrator(SessionStore sessions) {
        return new AuthOrchestrator(new java.util.ArrayList<>(), mock(), sessions, mock(), mock(),
                mock(), events, mock(), mock(), mock(), mock(), new com.fasterxml.jackson.databind.ObjectMapper(),
                false, false, mock(), 3600000, 10);
    }

    @Test
    void revokingOneSessionPublishesSessionRevokedWithTheDevice() {
        SessionStore sessions = mock(SessionStore.class);
        AuthSessionModel s = new AuthSessionModel();
        s.setId("s1");
        s.setUserId("u1");
        s.setDeviceInfo("Chrome on Linux");
        when(sessions.findById("s1")).thenReturn(Optional.of(s));

        assertThat(orchestrator(sessions).logoutSession("s1", "u1")).isTrue();

        assertThat(types()).containsExactly(EventType.SESSION_REVOKED);       // not LOGOUT: the user didn't log out
        assertThat(published().get(0).deviceInfo()).isEqualTo("Chrome on Linux");
        assertThat(published().get(0).metadata()).containsEntry("sessionId", "s1");
        verify(sessions).revokeById("s1");
    }

    @Test
    void revokingSomeoneElsesSessionOrAMissingOneIsRejectedWithoutAnEvent() {
        SessionStore sessions = mock(SessionStore.class);
        AuthSessionModel s = new AuthSessionModel();
        s.setId("s1");
        s.setUserId("someone-else");
        when(sessions.findById("s1")).thenReturn(Optional.of(s));
        when(sessions.findById("missing")).thenReturn(Optional.empty());
        AuthOrchestrator o = orchestrator(sessions);

        assertThatThrownBy(() -> o.logoutSession("s1", "u1")).isInstanceOf(SecurityException.class);
        assertThat(o.logoutSession("missing", "u1")).isFalse();
        verify(events, never()).publish(any());
    }

    @Test
    void signingOutOtherDevicesPublishesOtherSessionsRevokedAndLogoutAllStillPublishesLogout() {
        SessionStore sessions = mock(SessionStore.class);
        AuthOrchestrator o = orchestrator(sessions);

        o.logoutOtherSessions("u1", "current");
        o.logoutAll("u1");

        assertThat(types()).containsExactly(EventType.OTHER_SESSIONS_REVOKED, EventType.LOGOUT);
        verify(sessions).revokeAllByUserIdExcept("u1", "current");
        verify(sessions).revokeAllByUserId("u1");
    }
}
