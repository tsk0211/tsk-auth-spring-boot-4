package dev.tsk.auth.core.authz.abac;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses stored condition-expression strings (e.g. {@code "actor.tenantId == resource.tenantId"})
 * into evaluable {@link Condition}s.
 *
 * Deliberately supports a tiny, fixed grammar instead of a general expression language (SpEL,
 * OGNL, or similar): a single comparison of the form {@code <operand> <op> <operand>}, where each
 * operand is either {@code actor.<field>}, {@code resource.<field>}, or a literal
 * ({@code 'string'}, {@code true}/{@code false}, or a number), and {@code <op>} is one of
 * {@code ==}, {@code !=}, {@code in}. This closes off the injection surface a full expression
 * evaluator would open on data that is persisted and editable through an admin API — there is no
 * method-call syntax, no arbitrary field traversal beyond one level, and no way to reach outside
 * the two supplied {@link Attributes} bags.
 *
 * Whitespace: optional around {@code ==}/{@code !=} ({@code actor.a=='x'} is fine), but required
 * around {@code in}, which is a word and would otherwise be indistinguishable from the tail of a
 * field name. Comparison is value-based for numbers — see {@link #valuesEqual}.
 *
 * Parsing is fail-closed: any expression that doesn't match the grammar throws
 * {@link IllegalArgumentException} at registration/load time, rather than being silently ignored
 * or evaluated leniently at request time.
 */
public final class ConditionRegistry {

    /**
     * {@code <operand> in (a, b, c)}. {@code in} is a word operator, so it MUST stay
     * whitespace-delimited: without the mandatory {@code \s+} before it, {@code actor.origin} would
     * parse as field {@code actor.orig} followed by {@code in}.
     */
    private static final Pattern IN_COMPARISON =
            Pattern.compile("(\\S++)\\s++in\\s++(.+)");

    /** The {@code (a, b, c)} list on the right of {@code in}; the caller has trimmed it first. */
    private static final Pattern IN_LIST = Pattern.compile("\\((.*)\\)");

    private final ConcurrentHashMap<String, Condition> cache = new ConcurrentHashMap<>();

    /** Parses (and caches) {@code expression} into a {@link Condition}. Throws if malformed. */
    public Condition parse(String expression) {
        Objects.requireNonNull(expression, "expression must not be null");
        return cache.computeIfAbsent(expression, ConditionRegistry::compile);
    }

    private static Condition compile(String expression) {
        // 'in' is checked first because it is the more specific shape; an expression carrying an
        // ==/!= operator can never match IN_COMPARISON (its literal 'in' would have to appear
        // whitespace-delimited right after a space-free left operand).
        // The patterns run on the expression with its outer whitespace already trimmed, so none of them needs a
        // leading or trailing \s*, which is what made the old patterns backtrack on long inputs.
        String trimmed = trimRegexSpace(expression);
        Matcher in = IN_COMPARISON.matcher(trimmed);
        if (in.matches()) {
            return compileIn(expression, Operand.parse(in.group(1)), in.group(2));
        }

        // <operand> ==|!= <operand>. Whitespace around the operator is optional, so actor.a=='x' and
        // actor.a == 'x' are the same expression.
        int op = firstEqualityOperator(trimmed);
        String rightRaw = op < 0 ? "" : trimRegexSpace(trimmed.substring(op + 2));
        if (rightRaw.isEmpty() || hasLineTerminator(trimmed)) {
            throw new IllegalArgumentException("Malformed ABAC condition (expected "
                    + "'<operand> == <operand>', '<operand> != <operand>', or '<operand> in (a, b)'): "
                    + expression);
        }
        // The FIRST operator splits the expression, so a literal holding == (e.g. 'a==b') stays in the right operand.
        Operand left = Operand.parse(trimRegexSpace(trimmed.substring(0, op)));
        Operand right = Operand.parse(rightRaw);
        boolean negate = trimmed.startsWith("!=", op);
        return (actor, resource) -> {
            Object leftVal = left.resolve(actor, resource);
            Object rightVal = right.resolve(actor, resource);
            // Fail closed: an attribute that is not there (e.g. the default NoOpAttributeSource) must not
            // make "actor.x == resource.x" true via null == null, nor "!=" true via null != value.
            if (isMissing(left, leftVal) || isMissing(right, rightVal)) {
                return false;
            }
            return negate != valuesEqual(leftVal, rightVal);
        };
    }

    /** Index of the first {@code ==} or {@code !=}, or -1. */
    private static int firstEqualityOperator(String s) {
        int eq = s.indexOf("==");
        int ne = s.indexOf("!=");
        if (eq < 0) return ne;
        if (ne < 0) return eq;
        return Math.min(eq, ne);
    }

    /** Trims exactly the characters a regex {@code \\s} matches (space, tab, newline, vertical tab, form feed, return). */
    private static String trimRegexSpace(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && isRegexSpace(s.charAt(start))) start++;
        while (end > start && isRegexSpace(s.charAt(end - 1))) end--;
        return s.substring(start, end);
    }

    private static boolean isRegexSpace(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == 0x0B || c == '\f' || c == '\r';
    }

    /** A regex {@code .} does not match these, so an operand holding one was never accepted; keep it that way. */
    private static boolean hasLineTerminator(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\n' || c == '\r' || c == '\u0085' || c == '\u2028' || c == '\u2029') return true;
        }
        return false;
    }

    private static boolean isMissing(Operand operand, Object value) {
        return value == null && operand instanceof FieldOperand;
    }

    private static Condition compileIn(String expression, Operand left, String rightRaw) {
        Matcher listMatcher = IN_LIST.matcher(rightRaw.trim());
        if (!listMatcher.matches()) {
            throw new IllegalArgumentException(
                    "Malformed 'in' list (expected '(a, b, c)'): " + expression);
        }
        List<Operand> options = new ArrayList<>();
        for (String part : listMatcher.group(1).split(",")) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) {
                throw new IllegalArgumentException("Empty element in 'in' list: " + expression);
            }
            options.add(Operand.parse(trimmed));
        }
        return (actor, resource) -> {
            Object leftVal = left.resolve(actor, resource);
            if (isMissing(left, leftVal)) {
                return false;
            }
            for (Operand option : options) {
                Object optionVal = option.resolve(actor, resource);
                if (!isMissing(option, optionVal) && valuesEqual(leftVal, optionVal)) {
                    return true;
                }
            }
            return false;
        };
    }

    /**
     * Equality for two resolved operands. Numbers compare by value, not by box type: which
     * {@link Number} subclass an attribute arrives as is an artifact of the storage/serialization
     * layer (a JDBC {@code INT} column yields Integer, a {@code BIGINT} Long, Jackson picks by
     * magnitude), never a semantic distinction the policy author expressed — so
     * {@code actor.level == 5} must hold for Integer 5, Long 5, and BigDecimal 5 alike. Everything
     * else falls through to {@link Objects#equals}, deliberately: a Boolean attribute does not
     * equal the string {@code 'true'}, because unlike the numeric case that reflects a real
     * modelling choice in the {@link AttributeSource}, not a plumbing detail.
     */
    private static boolean valuesEqual(Object a, Object b) {
        if (a instanceof Number na && b instanceof Number nb) {
            return toBigDecimal(na).compareTo(toBigDecimal(nb)) == 0;
        }
        return Objects.equals(a, b);
    }

    /** Total (never-throwing) widening of any {@link Number} to a comparable {@link BigDecimal}. */
    private static BigDecimal toBigDecimal(Number n) {
        if (n instanceof BigDecimal bd) {
            return bd;
        }
        if (n instanceof BigInteger bi) {
            return new BigDecimal(bi);
        }
        if (n instanceof Double || n instanceof Float) {
            return BigDecimal.valueOf(n.doubleValue());
        }
        // Byte/Short/Integer/Long and the atomic/accumulator Numbers are all exactly a long.
        return BigDecimal.valueOf(n.longValue());
    }

    /** A single operand: an actor/resource field reference, or a literal value. */
    private sealed interface Operand permits FieldOperand, LiteralOperand {

        Object resolve(Attributes actor, Attributes resource);

        static Operand parse(String token) {
            if (token.startsWith("actor.")) {
                return new FieldOperand(true, token.substring("actor.".length()));
            }
            if (token.startsWith("resource.")) {
                return new FieldOperand(false, token.substring("resource.".length()));
            }
            if (token.startsWith("'") && token.endsWith("'") && token.length() >= 2) {
                return new LiteralOperand(token.substring(1, token.length() - 1));
            }
            if ("true".equals(token) || "false".equals(token)) {
                return new LiteralOperand(Boolean.parseBoolean(token));
            }
            // Two separate branches on purpose. A single conditional expression with a `double`
            // branch and a `long` branch triggers binary numeric promotion (JLS 15.25): the whole
            // expression becomes `double`, so an integer literal boxes as Double and then never
            // equals an Integer/Long attribute. Comparison is value-based (see valuesEqual), but
            // the literal's own type still has to be honest.
            if (token.matches("-?\\d+")) {
                return new LiteralOperand(Long.parseLong(token));
            }
            if (token.matches("-?\\d+\\.\\d+")) {
                return new LiteralOperand(Double.parseDouble(token));
            }
            throw new IllegalArgumentException(
                    "Malformed ABAC operand (expected actor.<field>, resource.<field>, or a literal): " + token);
        }
    }

    private record FieldOperand(boolean actorSide, String field) implements Operand {
        @Override
        public Object resolve(Attributes actor, Attributes resource) {
            return (actorSide ? actor : resource).get(field);
        }
    }

    private record LiteralOperand(Object value) implements Operand {
        @Override
        public Object resolve(Attributes actor, Attributes resource) {
            return value;
        }
    }
}
