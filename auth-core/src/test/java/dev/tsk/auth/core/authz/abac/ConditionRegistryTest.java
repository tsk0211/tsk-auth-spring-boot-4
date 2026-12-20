package dev.tsk.auth.core.authz.abac;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ConditionRegistryTest {

    private final ConditionRegistry registry = new ConditionRegistry();

    @Test
    void equalsFieldComparison_evaluatesCorrectly() {
        Condition c = registry.parse("actor.tenantId == resource.tenantId");
        Attributes actor = Attributes.of(Map.of("tenantId", "t1"));
        Attributes resourceMatch = Attributes.of(Map.of("tenantId", "t1"));
        Attributes resourceMismatch = Attributes.of(Map.of("tenantId", "t2"));

        assertThat(c.test(actor, resourceMatch)).isTrue();
        assertThat(c.test(actor, resourceMismatch)).isFalse();
    }

    @Test
    void notEqualsWithLiteral_evaluatesCorrectly() {
        Condition c = registry.parse("resource.status != 'LOCKED'");
        assertThat(c.test(Attributes.empty(), Attributes.of(Map.of("status", "OPEN")))).isTrue();
        assertThat(c.test(Attributes.empty(), Attributes.of(Map.of("status", "LOCKED")))).isFalse();
    }

    @Test
    void booleanLiteral_evaluatesCorrectly() {
        Condition c = registry.parse("actor.active == true");
        assertThat(c.test(Attributes.of(Map.of("active", true)), Attributes.empty())).isTrue();
        assertThat(c.test(Attributes.of(Map.of("active", false)), Attributes.empty())).isFalse();
    }

    @Test
    void inList_evaluatesCorrectly() {
        Condition c = registry.parse("actor.plan in ('PRO', 'ENTERPRISE')");
        assertThat(c.test(Attributes.of(Map.of("plan", "PRO")), Attributes.empty())).isTrue();
        assertThat(c.test(Attributes.of(Map.of("plan", "FREE")), Attributes.empty())).isFalse();
    }

    // ── Numeric literals ─────────────────────────────────────────────────────────
    // Regression: the integer branch used to be promoted to double by the conditional operator
    // (JLS 15.25 binary numeric promotion), so every whole-number literal boxed as Double and
    // matched nothing. It failed closed, which made it look like ABAC simply didn't work.

    @Test
    void integerLiteral_isNotSilentlyPromotedToDouble() {
        Condition c = registry.parse("actor.level == 5");

        assertThat(c.test(Attributes.of(Map.of("level", 5L)), Attributes.empty())).isTrue();
        assertThat(c.test(Attributes.of(Map.of("level", 6L)), Attributes.empty())).isFalse();
    }

    @Test
    void integerLiteral_matchesRegardlessOfTheAttributesBoxType() {
        Condition c = registry.parse("actor.level == 5");

        // Which Number subclass an attribute arrives as is a storage/serialization artifact
        // (INT column -> Integer, BIGINT -> Long, JDBC NUMERIC -> BigDecimal), not a semantic
        // difference the policy author expressed.
        assertThat(c.test(Attributes.of(Map.of("level", 5)), Attributes.empty())).isTrue();
        assertThat(c.test(Attributes.of(Map.of("level", 5L)), Attributes.empty())).isTrue();
        assertThat(c.test(Attributes.of(Map.of("level", (short) 5)), Attributes.empty())).isTrue();
        assertThat(c.test(Attributes.of(Map.of("level", new java.math.BigDecimal("5.00"))), Attributes.empty())).isTrue();
        assertThat(c.test(Attributes.of(Map.of("level", 5.0d)), Attributes.empty())).isTrue();
    }

    @Test
    void decimalLiteral_evaluatesCorrectly() {
        Condition c = registry.parse("resource.price == 19.99");

        assertThat(c.test(Attributes.empty(), Attributes.of(Map.of("price", 19.99d)))).isTrue();
        assertThat(c.test(Attributes.empty(), Attributes.of(Map.of("price", new java.math.BigDecimal("19.99"))))).isTrue();
        assertThat(c.test(Attributes.empty(), Attributes.of(Map.of("price", 20.00d)))).isFalse();
    }

    @Test
    void negativeAndNotEqualsNumericLiterals_evaluateCorrectly() {
        Condition negative = registry.parse("actor.balance == -3");
        assertThat(negative.test(Attributes.of(Map.of("balance", -3)), Attributes.empty())).isTrue();

        Condition notEqual = registry.parse("actor.level != 5");
        assertThat(notEqual.test(Attributes.of(Map.of("level", 5)), Attributes.empty())).isFalse();
        assertThat(notEqual.test(Attributes.of(Map.of("level", 7)), Attributes.empty())).isTrue();
    }

    @Test
    void numericInList_evaluatesCorrectly() {
        Condition c = registry.parse("actor.level in (5, 6)");

        assertThat(c.test(Attributes.of(Map.of("level", 5)), Attributes.empty())).isTrue();
        assertThat(c.test(Attributes.of(Map.of("level", 6L)), Attributes.empty())).isTrue();
        assertThat(c.test(Attributes.of(Map.of("level", 7)), Attributes.empty())).isFalse();
    }

    @Test
    void largeLongLiteral_doesNotLosePrecisionThroughDouble() {
        // 2^53 + 1 is not representable as a double; comparing via double would wrongly match 2^53.
        Condition c = registry.parse("actor.id == 9007199254740993");

        assertThat(c.test(Attributes.of(Map.of("id", 9007199254740993L)), Attributes.empty())).isTrue();
        assertThat(c.test(Attributes.of(Map.of("id", 9007199254740992L)), Attributes.empty())).isFalse();
    }

    @Test
    void nonNumericAttribute_doesNotCoerceIntoNumericComparison() {
        // Strings and Booleans stay strict: unlike Integer-vs-Long, a String '5' or 'true' reflects
        // a real modelling choice in the AttributeSource, not a plumbing detail.
        assertThat(registry.parse("actor.level == 5")
                .test(Attributes.of(Map.of("level", "5")), Attributes.empty())).isFalse();
        assertThat(registry.parse("actor.active == true")
                .test(Attributes.of(Map.of("active", "true")), Attributes.empty())).isFalse();
    }

    @Test
    void missingAttribute_deniesRatherThanThrowing() {
        Condition c = registry.parse("actor.level == 5");
        assertThat(c.test(Attributes.empty(), Attributes.empty())).isFalse();
    }

    // ── Whitespace around operators ──────────────────────────────────────────────

    @Test
    void whitespaceAroundSymbolicOperatorIsOptional() {
        Attributes actor = Attributes.of(Map.of("tenantId", "t1"));

        assertThat(registry.parse("actor.tenantId=='t1'").test(actor, Attributes.empty())).isTrue();
        assertThat(registry.parse("actor.tenantId =='t1'").test(actor, Attributes.empty())).isTrue();
        assertThat(registry.parse("actor.tenantId!= 't1'").test(actor, Attributes.empty())).isFalse();
    }

    @Test
    void literalContainingTheOperatorStillParsesAsOneOperand() {
        Condition c = registry.parse("actor.note == 'a==b'");
        assertThat(c.test(Attributes.of(Map.of("note", "a==b")), Attributes.empty())).isTrue();
        assertThat(c.test(Attributes.of(Map.of("note", "a")), Attributes.empty())).isFalse();
    }

    @Test
    void inRequiresWhitespace_soFieldNamesEndingInInAreNotMisparsed() {
        // 'origin' must not be read as field 'orig' + operator 'in'.
        Condition c = registry.parse("actor.origin == 'EU'");
        assertThat(c.test(Attributes.of(Map.of("origin", "EU")), Attributes.empty())).isTrue();

        assertThatThrownBy(() -> registry.parse("actor.plan in('PRO')"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void malformedExpression_failsClosedAtParseTime() {
        assertThatThrownBy(() -> registry.parse("actor.tenantId"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void injectionShapedExpression_rejected() {
        assertThatThrownBy(() -> registry.parse("actor.tenantId == System.exit(1)"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> registry.parse("Runtime.getRuntime().exec('rm -rf /') == true"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void malformedInList_rejected() {
        assertThatThrownBy(() -> registry.parse("actor.plan in PRO, ENTERPRISE"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void missingAttributes_failClosed() {
        Attributes none = Attributes.empty();
        Attributes tenant = Attributes.of(Map.of("tenantId", "t1"));

        // null == null must not pass (the default NoOpAttributeSource supplies no attributes at all)
        assertThat(registry.parse("actor.tenantId == resource.tenantId").test(none, none)).isFalse();
        assertThat(registry.parse("actor.tenantId == resource.tenantId").test(tenant, none)).isFalse();
        // and a missing attribute must not satisfy "!=" either
        assertThat(registry.parse("actor.tenantId != resource.tenantId").test(none, none)).isFalse();
        assertThat(registry.parse("resource.status != 'LOCKED'").test(none, none)).isFalse();
        // 'in': a missing left side, or missing options, never match
        assertThat(registry.parse("actor.plan in ('PRO', 'TEAM')").test(none, none)).isFalse();
        assertThat(registry.parse("actor.plan in (resource.plan)").test(Attributes.of(Map.of("plan", "PRO")), none)).isFalse();
    }

    @Test
    void parseIsCached() {
        Condition first = registry.parse("actor.tenantId == resource.tenantId");
        Condition second = registry.parse("actor.tenantId == resource.tenantId");
        assertThat(first).isSameAs(second);
    }

    @Test
    void rejectsOperandsThatSpanLines() {
        for (String bad : new String[] {"actor.a == 'x\ny'", "actor.a ==\r'x'", "actor.a == 'x\u2028'", "actor.a == "}) {
            assertThatThrownBy(() -> registry.parse(bad)).isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Test
    void ignoresSurroundingWhitespaceAroundTheOperator() {
        Condition c = registry.parse("  actor.tenantId\t==   resource.tenantId  ");
        Attributes a = Attributes.of(Map.of("tenantId", "t1"));
        assertThat(c.test(a, a)).isTrue();
    }
}
