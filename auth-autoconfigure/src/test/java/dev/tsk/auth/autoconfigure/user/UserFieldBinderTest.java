package dev.tsk.auth.autoconfigure.user;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.BaseUser;
import jakarta.validation.Validation;
import org.junit.jupiter.api.Test;

import java.time.LocalDate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** JSON in, typed fields out: conversion, the developer's validation annotations, and what is never touched. */
class UserFieldBinderTest {

    private static final ObjectMapper MAPPER = new ObjectMapper().findAndRegisterModules();

    private static UserFieldBinder binder(boolean rejectUnknown) {
        return new UserFieldBinder(UserFields.of(Member.class, List.of(), List.of("locked")), MAPPER,
                Validation.buildDefaultValidatorFactory().getValidator(), rejectUnknown);
    }

    private final UserFieldBinder binder = binder(false);

    private static Map<String, Object> body(Object... pairs) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) m.put((String) pairs[i], pairs[i + 1]);
        return m;
    }

    private static Member member() {
        return new Member();
    }

    // ── reading ───────────────────────────────────────────────────────────────

    @Test
    void theProfileShowsEveryCustomFieldExceptTheSensitiveOnes() {
        Member m = member();
        m.setCompanyName("Acme");

        Map<String, Object> read = binder.read(m);

        assertThat(read).containsEntry("companyName", "Acme").containsEntry("tier", Member.Tier.FREE)
                .containsEntry("createdVia", "web").containsEntry("locked", "initial");
        assertThat(read).doesNotContainKeys("internalScore", "billingId");
    }

    // ── sign-up ───────────────────────────────────────────────────────────────

    @Test
    void signUpConvertsEachValueToTheTypeOfItsField() {
        Member m = member();

        binder.onRegister(m, body("companyName", "Acme", "age", 30, "birthDate", "1994-05-01", "tier", "GOLD",
                "newsletter", true, "visits", 3));

        assertThat(m.getCompanyName()).isEqualTo("Acme");
        assertThat(m.getAge()).isEqualTo(30);
        assertThat(m.getBirthDate()).isEqualTo(LocalDate.of(1994, 5, 1));
        assertThat(m.getTier()).isEqualTo(Member.Tier.GOLD);
        assertThat(m.isNewsletter()).isTrue();
        assertThat(m.getVisits()).isEqualTo(3);
    }

    @Test
    void sensitiveReadOnlyAndFinalFieldsInARequestAreDroppedAsIfTheyDidNotExist() {
        Member m = member();

        binder.onRegister(m, body("companyName", "Acme", "internalScore", 999, "billingId", "hacked",
                "locked", "changed", "createdVia", "mobile"));

        assertThat(m.getInternalScore()).isEqualTo(7);
        assertThat(m.getBillingId()).isEqualTo("bill-1");
        assertThat(m.getLocked()).isEqualTo("initial");
        assertThat(m.getCreatedVia()).isEqualTo("web");
    }

    @Test
    void theBaseFieldsAndUnknownNamesInACustomFieldMapChangeNothing() {
        Member m = member();
        m.setId("original");

        binder.onRegister(m, body("companyName", "Acme", "id", "stolen", "status", "ADMIN", "emailVerified", true, "typo", 1));

        assertThat(m.getId()).isEqualTo("original");
        assertThat(m.getStatus()).isEqualTo("ACTIVE");
        assertThat(m.isEmailVerified()).isFalse();
    }

    @Test
    void aWrongTypeNamesTheFieldAndSayWhatIsExpected() {
        assertThatThrownBy(() -> binder.onRegister(member(), body("companyName", "Acme", "age", "abc")))
                .isInstanceOfSatisfying(UserFieldException.class, e -> assertThat(e.errors()).containsEntry("age", "must be a number"));
        assertThatThrownBy(() -> binder.onRegister(member(), body("companyName", "Acme", "tier", "PLATINUM")))
                .isInstanceOfSatisfying(UserFieldException.class,
                        e -> assertThat(e.errors().get("tier")).startsWith("must be one of").contains("GOLD"));
        assertThatThrownBy(() -> binder.onRegister(member(), body("companyName", "Acme", "birthDate", "yesterday")))
                .isInstanceOfSatisfying(UserFieldException.class, e -> assertThat(e.errors().get("birthDate")).contains("ISO-8601"));
        assertThatThrownBy(() -> binder.onRegister(member(), body("companyName", "Acme", "newsletter", "maybe")))
                .isInstanceOfSatisfying(UserFieldException.class, e -> assertThat(e.errors()).containsEntry("newsletter", "must be true or false"));
    }

    @Test
    void theDevelopersValidationAnnotationsAreEnforced() {
        assertThatThrownBy(() -> binder.onRegister(member(), body("companyName", "x".repeat(21))))
                .isInstanceOfSatisfying(UserFieldException.class, e -> assertThat(e.errors()).containsKey("companyName"));
        assertThatThrownBy(() -> binder.onRegister(member(), body("companyName", "Acme", "age", 200)))
                .isInstanceOfSatisfying(UserFieldException.class, e -> assertThat(e.errors()).containsKey("age"));
    }

    @Test
    void aRequiredFieldThatWasNotSentIsAnError() {
        assertThatThrownBy(() -> binder.onRegister(member(), body("age", 30)))
                .isInstanceOfSatisfying(UserFieldException.class, e -> assertThat(e.errors()).containsKey("companyName"));
        assertThatThrownBy(() -> binder.onRegister(member(), Map.of()))
                .isInstanceOfSatisfying(UserFieldException.class, e -> assertThat(e.errors()).containsKey("companyName"));
    }

    @Test
    void severalProblemsAreAllReportedTogether() {
        assertThatThrownBy(() -> binder.onRegister(member(), body("age", "abc", "tier", "NOPE")))
                .isInstanceOfSatisfying(UserFieldException.class, e -> {
                    assertThat(e.errors()).containsKeys("age", "tier");
                    assertThat(e.getMessage()).isEqualTo("Validation failed");
                });
    }

    @Test
    void aSingleProblemIsItsOwnMessageAndTheBodyHasTheUsualShape() {
        UserFieldException e = org.junit.jupiter.api.Assertions.assertThrows(UserFieldException.class,
                () -> binder.onRegister(member(), body("companyName", "Acme", "age", "abc")));

        assertThat(e.getMessage()).isEqualTo("must be a number");
        assertThat(e.body()).containsEntry("success", false).containsEntry("message", "must be a number")
                .containsEntry("errors", Map.of("age", "must be a number"));
    }

    @Test
    void aBadRequestLeavesTheUserUntouched() {
        Member m = member();

        assertThatThrownBy(() -> binder.onRegister(m, body("companyName", "Acme", "tier", "GOLD", "age", "abc")))
                .isInstanceOf(UserFieldException.class);

        assertThat(m.getCompanyName()).as("valid values are not applied when any value is bad").isNull();
        assertThat(m.getTier()).isEqualTo(Member.Tier.FREE);
    }

    @Test
    void aPrimitiveFieldCannotBeSetToNull() {
        assertThatThrownBy(() -> binder.onRegister(member(), body("companyName", "Acme", "visits", null)))
                .isInstanceOfSatisfying(UserFieldException.class, e -> assertThat(e.errors()).containsEntry("visits", "must not be null"));
    }

    // ── PATCH ─────────────────────────────────────────────────────────────────

    private Member registered() {
        Member m = member();
        binder.onRegister(m, body("companyName", "Acme", "age", 30));
        return m;
    }

    @Test
    void patchChangesOnlyTheFieldsSentAndReportsWhichChanged() {
        Member m = registered();

        List<String> changed = binder.onUpdate(m, body("companyName", "NewCo", "age", 30));

        assertThat(m.getCompanyName()).isEqualTo("NewCo");
        assertThat(m.getAge()).isEqualTo(30);
        assertThat(m.getTier()).isEqualTo(Member.Tier.FREE);
        assertThat(changed).containsExactly("companyName");   // age was sent but did not change
    }

    @Test
    void patchCanClearAnOptionalFieldWithNull() {
        Member m = registered();

        assertThat(binder.onUpdate(m, body("age", null))).containsExactly("age");
        assertThat(m.getAge()).isNull();
    }

    @Test
    void patchDoesNotRequireTheFieldsItDoesNotMention() {
        Member m = member();   // companyName is null: a required field, but this PATCH does not touch it
        assertThat(binder.onUpdate(m, body("visits", 5))).containsExactly("visits");
    }

    @Test
    void patchValidatesWhatItDoesSend() {
        Member m = registered();

        assertThatThrownBy(() -> binder.onUpdate(m, body("companyName", "")))
                .isInstanceOfSatisfying(UserFieldException.class, e -> assertThat(e.errors()).containsKey("companyName"));
        assertThat(m.getCompanyName()).isEqualTo("Acme");
    }

    @Test
    void patchLeavesSensitiveAndReadOnlyFieldsAlone() {
        Member m = registered();

        List<String> changed = binder.onUpdate(m, body("internalScore", 1, "billingId", "x", "locked", "y", "createdVia", "z"));

        assertThat(changed).isEmpty();
        assertThat(m.getInternalScore()).isEqualTo(7);
        assertThat(m.getBillingId()).isEqualTo("bill-1");
        assertThat(m.getLocked()).isEqualTo("initial");
    }

    @Test
    void anEmptyPatchChangesNothing() {
        assertThat(binder.onUpdate(registered(), Map.of())).isEmpty();
        assertThat(binder.onUpdate(registered(), null)).isEmpty();
    }

    // ── unknown-fields=reject ─────────────────────────────────────────────────

    @Test
    void inRejectModeUnknownNamesAreA400() {
        assertThatThrownBy(() -> binder(true).onUpdate(registered(), body("compnayName", "typo")))
                .isInstanceOfSatisfying(UserFieldException.class, e -> assertThat(e.errors()).containsEntry("compnayName", "is not a known field"));
    }

    @Test
    void inRejectModeASensitiveFieldIsReportedExactlyLikeAnUnknownOneSoItsExistenceIsNotConfirmed() {
        UserFieldBinder reject = binder(true);
        Map<String, String> sensitive = org.junit.jupiter.api.Assertions.assertThrows(UserFieldException.class,
                () -> reject.onUpdate(registered(), body("internalScore", 1))).errors();
        Map<String, String> unknown = org.junit.jupiter.api.Assertions.assertThrows(UserFieldException.class,
                () -> reject.onUpdate(registered(), body("internalScorf", 1))).errors();

        assertThat(sensitive.values()).containsExactlyElementsOf(unknown.values());
        assertThat(sensitive.values()).containsExactly("is not a known field");
    }

    @Test
    void inRejectModeReadOnlyFieldsAreRefusedToo() {
        assertThatThrownBy(() -> binder(true).onUpdate(registered(), body("locked", "x")))
                .isInstanceOf(UserFieldException.class);
    }

    // ── switched off, or not the application's class ──────────────────────────

    @Test
    void whenCustomFieldsAreSwitchedOffNothingIsReadOrWritten() {
        UserFieldBinder off = UserFieldBinder.disabled(UserFields.none(Member.class));
        Member m = member();

        off.onRegister(m, body("companyName", "Acme", "age", 30));
        assertThat(off.onUpdate(m, body("companyName", "x"))).isEmpty();

        assertThat(m.getCompanyName()).isNull();
        assertThat(off.read(m)).isEmpty();
    }

    @Test
    void aUserOfAnotherClassIsNotTouched() {
        BaseUser plain = new BaseUser();
        binder.onRegister(plain, body("companyName", "Acme"));
        assertThat(binder.onUpdate(plain, body("companyName", "Acme"))).isEmpty();
    }

    @Test
    void withNoValidatorOnTheClasspathTypesStillConvertButConstraintsAreNotChecked() {
        UserFieldBinder noValidator = new UserFieldBinder(UserFields.of(Member.class, List.of(), List.of()), MAPPER, null, false);
        Member m = member();

        noValidator.onRegister(m, body("companyName", "x".repeat(50), "age", 30));

        assertThat(m.getCompanyName()).hasSize(50);
        assertThatThrownBy(() -> noValidator.onRegister(member(), body("age", "abc"))).isInstanceOf(UserFieldException.class);
    }
}
