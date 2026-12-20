package dev.tsk.email.template;

import com.fasterxml.jackson.annotation.JsonIgnore;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static dev.tsk.email.template.TemplateEngine.Mode.HTML;
import static dev.tsk.email.template.TemplateEngine.Mode.SUBJECT;
import static dev.tsk.email.template.TemplateEngine.Mode.TEXT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TemplateEngineTest {

    public record Address(String city, String country) {}

    public static class User {
        public String name = "Alice <b>";
        public Address address = new Address("Pune", "India");
        public Instant createdAt = Instant.parse("2026-10-02T10:00:00Z");
        @JsonIgnore public String passwordHash = "HASH";
        public List<String> roles = List.of("USER", "ADMIN");
    }

    private final Map<String, Object> ctx = TemplateContext.builder().put("user", new User()).put("link", "https://app.test/v?t=1&x=2").build();

    @Test
    void readsPathsFromAnEntityAndEscapesHtml() {
        assertThat(TemplateEngine.render("Hi {{user.name}} from {{ user.address.city }}", ctx, null, HTML))
                .isEqualTo("Hi Alice &lt;b&gt; from Pune");
        assertThat(TemplateEngine.render("Hi {{user.name}}", ctx, null, TEXT)).isEqualTo("Hi Alice <b>");
        assertThat(TemplateEngine.render("{{user.roles.1}} {{user.createdAt}}", ctx, null, TEXT)).isEqualTo("ADMIN 2026-10-02T10:00:00Z");
    }

    @Test
    void jsonIgnoreFieldsAreNotReachable() {
        assertThat(TemplateEngine.render("[{{user.passwordHash}}]", ctx, null, TEXT)).isEqualTo("[]");
    }

    @Test
    void missingValuesRenderEmpty() {
        assertThat(TemplateEngine.render("[{{user.nothing.deeper}}][{{nope}}]", ctx, null, TEXT)).isEqualTo("[][]");
    }

    @Test
    void conditionalBlocks() {
        String t = "A{{#if user.address.city}}-{{user.address.city}}{{/if}}{{#if user.phone}}-PHONE{{/if}}B";
        assertThat(TemplateEngine.render(t, ctx, null, TEXT)).isEqualTo("A-PuneB");
    }

    @Test
    void subjectsCannotCarryLineBreaks() {
        Map<String, Object> evil = TemplateContext.builder().put("name", "Bob\r\nBcc: evil@x.com").build();
        assertThat(TemplateEngine.render("Hello {{name}}", evil, null, SUBJECT)).doesNotContain("\r").doesNotContain("\n");
    }

    @Test
    void substitutedValuesAreNeverRescanned() {
        Map<String, Object> c = TemplateContext.builder().put("a", "{{secret}}").put("secret", "LEAK").build();
        assertThat(TemplateEngine.render("{{a}}", c, null, TEXT)).isEqualTo("{{secret}}");
    }

    @Test
    void schemaRestrictsPlaceholdersAndValidatesLinks() {
        TemplateSchema schema = TemplateSchema.builder("T", "test").text("user.name", "name").url("link", "link").build();
        assertThat(TemplateEngine.render("{{user.name}} {{link}}", ctx, schema, TEXT)).startsWith("Alice");
        assertThatThrownBy(() -> TemplateEngine.render("{{user.passwordHash}}", ctx, schema, TEXT))
                .isInstanceOf(TemplateRenderException.class).hasMessageContaining("user.passwordHash");
        Map<String, Object> bad = TemplateContext.builder().put("link", "javascript:alert(1)").build();
        assertThatThrownBy(() -> TemplateEngine.render("{{link}}", bad, schema, HTML))
                .isInstanceOf(TemplateRenderException.class).hasMessageNotContaining("alert");
    }

    @Test
    void httpUrlCheck() {
        assertThat(TemplateEngine.isHttpUrl("https://a.test/x?y=1")).isTrue();
        assertThat(TemplateEngine.isHttpUrl("http://a.test")).isTrue();
        assertThat(TemplateEngine.isHttpUrl("ftp://a.test")).isFalse();
        assertThat(TemplateEngine.isHttpUrl("https://a.test/ x")).isFalse();
        assertThat(TemplateEngine.isHttpUrl("/relative")).isFalse();
        assertThat(TemplateEngine.isHttpUrl(null)).isFalse();
    }
}
