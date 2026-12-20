package dev.tsk.auth.autoconfigure.controller;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The constraints on each request body: what is accepted, and what is rejected with which message. */
class RequestDtoConstraintsTest {

    private static final Validator V = Validation.buildDefaultValidatorFactory().getValidator();

    private static Set<String> messages(Object dto) {
        return V.validate(dto).stream().map(ConstraintViolation::getMessage).collect(Collectors.toSet());
    }

    private static String repeat(int n) { return "x".repeat(n); }

    // ── login flow ────────────────────────────────────────────────────────────

    @Test
    void startLogin() {
        assertTrue(messages(new SessionsApi.StartLoginRequest("alice@x.com", "PASSWORD")).isEmpty());
        assertEquals(Set.of("identifier is required"), messages(new SessionsApi.StartLoginRequest(" ", null)));
        assertEquals(Set.of("identifier must be at most 320 characters"),
                messages(new SessionsApi.StartLoginRequest(repeat(321), null)));
        assertEquals(Set.of("method must be at most 32 characters"),
                messages(new SessionsApi.StartLoginRequest("a@x.com", repeat(33))));
    }

    @Test
    void submitFactor() {
        SessionsApi.SubmitFactorRequest r = new SessionsApi.SubmitFactorRequest();
        assertEquals(Set.of("value is required"), messages(r));            // type, factorId, rememberMe are optional
        r.setValue("pw");
        assertTrue(messages(r).isEmpty());
        r.setType(repeat(33)); r.setFactorId(repeat(101)); r.setValue(repeat(16001));
        assertEquals(Set.of("type must be at most 32 characters", "factorId must be at most 100 characters",
                "value must be at most 16000 characters"), messages(r));
    }

    @Test
    void challenge() {
        SessionsApi.ChallengeRequest c = new SessionsApi.ChallengeRequest();
        assertEquals(Set.of("factorId is required"), messages(c));
        c.setFactorId("FA1");
        assertTrue(messages(c).isEmpty());
    }

    // ── registration & credentials ────────────────────────────────────────────

    @Test
    void register() {
        RegistrationApi.RegisterRequest r = new RegistrationApi.RegisterRequest();
        assertEquals(Set.of("email is required", "password is required"), messages(r));
        r.setEmail("a@x.com"); r.setPassword("short");
        assertEquals(Set.of("Password must be at least 8 characters"), messages(r));
        r.setPassword("long-enough-1");
        assertTrue(messages(r).isEmpty());
        r.setPhone(repeat(31));
        assertEquals(Set.of("phone must be at most 30 characters"), messages(r));
    }

    @Test
    void passwordLimitIsInBytesNotCharacters() {
        RegistrationApi.RegisterRequest r = new RegistrationApi.RegisterRequest();
        r.setEmail("a@x.com");
        r.setPassword("1" + "a".repeat(71));                 // exactly BCrypt's limit
        assertTrue(messages(r).isEmpty());
        r.setPassword("1" + "a".repeat(72));                 // one byte over: BCrypt would throw -> must be a 400, not a 500
        assertEquals(Set.of("Password is too long"), messages(r));
        r.setPassword("1" + "é".repeat(35) + "a");           // 37 characters, 72 bytes: fine
        assertTrue(messages(r).isEmpty());
        r.setPassword("1" + "é".repeat(36));                 // 37 characters but 73 bytes: too long
        assertEquals(Set.of("Password is too long"), messages(r));
        r.setPassword("1234567");                            // under 8 characters
        assertEquals(Set.of("Password must be at least 8 characters"), messages(r));
    }

    @Test
    void resetAndForgotPassword() {
        assertTrue(messages(new RecoveriesApi.StartRecoveryRequest("a@x.com")).isEmpty());
        assertEquals(Set.of("email is required"), messages(new RecoveriesApi.StartRecoveryRequest("")));
        assertTrue(messages(new RecoveriesApi.ConfirmRecoveryRequest("tok", "long-enough-1")).isEmpty());
        assertEquals(Set.of("token is required", "newPassword is required"),
                messages(new RecoveriesApi.ConfirmRecoveryRequest(null, null)));
        assertEquals(Set.of("Password must be at least 8 characters"),
                messages(new RecoveriesApi.ConfirmRecoveryRequest("tok", "short")));
    }

    @Test
    void changePasswordAndPin() {
        AccountApi.ChangePasswordRequest p = new AccountApi.ChangePasswordRequest();
        assertEquals(Set.of("currentPassword is required", "newPassword is required"), messages(p));
        p.setCurrentPassword("old"); p.setNewPassword("1234567");
        assertEquals(Set.of("Password must be at least 8 characters"), messages(p));

        AccountApi.ChangePinRequest pin = new AccountApi.ChangePinRequest();
        assertEquals(Set.of("newPin is required"), messages(pin));
        pin.setNewPin("12");
        assertEquals(Set.of("newPin must be 4-8 digits"), messages(pin));
        pin.setNewPin("1234");
        assertTrue(messages(pin).isEmpty());
        pin.setNewPin("123456789");
        assertEquals(Set.of("newPin must be 4-8 digits"), messages(pin));
    }

    @Test
    void setupCredential_pinIsOptionalButFormatted() {
        AccountApi.SetupCredentialRequest r = new AccountApi.SetupCredentialRequest();
        r.setPassword("long-enough-1");
        assertTrue(messages(r).isEmpty());                 // no pin: fine
        r.setPin("");
        assertTrue(messages(r).isEmpty());                 // blank pin: treated as "none", as before
        r.setPin("12a4");
        assertEquals(Set.of("pin must be 4-8 digits"), messages(r));
        r.setPassword(null);
        assertTrue(messages(r).contains("password is required"));
    }

    @Test
    void updateProfile_bounded() {
        AccountApi.UpdateProfileRequest r = new AccountApi.UpdateProfileRequest();
        assertTrue(messages(r).isEmpty());                 // every field optional
        r.setUsername(repeat(101));
        r.setPhone(repeat(31));
        assertEquals(Set.of("username must be at most 100 characters", "phone must be at most 30 characters"), messages(r));
    }

    // ── factors ───────────────────────────────────────────────────────────────

    @Test
    void factorEnroll() {
        FactorEnrollRequest r = new FactorEnrollRequest();
        assertEquals(Set.of("type is required"), messages(r));
        r.setType("TOTP");
        assertTrue(messages(r).isEmpty());
        r.setType(repeat(33)); r.setLabel(repeat(101)); r.setAddress(repeat(255)); r.setPhone(repeat(33));
        assertEquals(Set.of("type must be at most 32 characters", "label must be at most 100 characters",
                "address must be at most 254 characters", "phone must be at most 32 characters"), messages(r));
    }

    @Test
    void factorConfirm() {
        FactorConfirmRequest r = new FactorConfirmRequest();
        assertEquals(Set.of("proof is required"), messages(r));
        r.setProof("123456");
        assertTrue(messages(r).isEmpty());
        r.setProof(repeat(16001));
        assertEquals(Set.of("proof must be at most 16000 characters"), messages(r));
    }

    // ── admin & policy ────────────────────────────────────────────────────────

    @Test
    void createRoleAndStatus() {
        AdminUserApi.CreateRoleRequest r = new AdminUserApi.CreateRoleRequest();
        assertEquals(Set.of("name is required"), messages(r));
        r.setName("EDITOR");
        r.setPermissions(List.of("project:read"));
        assertTrue(messages(r).isEmpty());
        r.setPermissions(List.of(repeat(130)));
        assertEquals(Set.of("permission must be at most 129 characters"), messages(r));

        AdminUserApi.StatusRequest st = new AdminUserApi.StatusRequest();
        assertEquals(Set.of("status is required"), messages(st));
        st.setStatus("SUSPENDED");
        assertTrue(messages(st).isEmpty());
    }

    @Test
    void relationship_roleRequiredAndFieldsBounded() {
        AdminUserApi.RelationshipRequest r = new AdminUserApi.RelationshipRequest();
        assertEquals(Set.of("role is required"), messages(r));
        r.setRole("ADMIN");
        assertTrue(messages(r).isEmpty());                 // global grant: no resource fields
        r.setResourceId(repeat(101));
        assertEquals(Set.of("resourceId must be at most 100 characters"), messages(r));
    }

    @Test
    void policyDraft_roleAndPolicyKeyStayOptional() {
        // Regression: a role-agnostic policy (null role) and an auto-generated key (null policyKey) are
        // valid — the store handles both. Requiring them was a behaviour change.
        PolicyAdminApi.CreateDraftRequest r = new PolicyAdminApi.CreateDraftRequest();
        r.setPermission("project:read");
        r.setConditionExpression("actor.tenantId == resource.tenantId");
        assertTrue(messages(r).isEmpty());

        r.setConditionExpression(repeat(501));
        assertEquals(Set.of("conditionExpression must be at most 500 characters"), messages(r));
        r.setConditionExpression(null);
        r.setPermission(null);
        assertEquals(Set.of("permission is required", "conditionExpression is required"), messages(r));
    }

    @Test
    void simulate_principalRequiredAndBounded() {
        PolicyAdminApi.SimulateRequest r = new PolicyAdminApi.SimulateRequest();
        assertEquals(Set.of("principalId is required"), messages(r));
        r.setPrincipalId("alice");
        r.setResourceId(repeat(101));
        assertEquals(Set.of("resourceId must be at most 100 characters"), messages(r));
    }
}
