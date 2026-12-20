package dev.tsk.email.template;

import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TemplateContextTest {

    enum Level { HIGH }

    record Inner(String v) {}

    record Outer(String name, Inner inner, Level level, UUID id) {}

    @Test
    void convertsRecordsEnumsAndNestedValues() {
        UUID id = UUID.randomUUID();
        Map<String, Object> ctx = TemplateContext.builder().put("o", new Outer("n", new Inner("deep"), Level.HIGH, id)).put("n", 5).put("flag", true).build();
        assertThat(TemplateEngine.resolve(ctx, "o.name")).isEqualTo("n");
        assertThat(TemplateEngine.resolve(ctx, "o.inner.v")).isEqualTo("deep");
        assertThat(TemplateEngine.resolve(ctx, "o.level")).isEqualTo("HIGH");
        assertThat(TemplateEngine.resolve(ctx, "o.id")).isEqualTo(id.toString());
        assertThat(TemplateEngine.resolve(ctx, "n")).isEqualTo("5");
        assertThat(TemplateEngine.resolve(ctx, "flag")).isEqualTo("true");
    }

    @Test
    void contextIsImmutable() {
        Map<String, Object> ctx = TemplateContext.builder().put("a", "b").build();
        assertThatThrownBy(() -> ctx.put("x", "y")).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void nullsAreSkippedSafely() {
        Map<String, Object> ctx = TemplateContext.builder().put("a", null).build();
        assertThat(TemplateEngine.resolve(ctx, "a")).isNull();
    }
}
