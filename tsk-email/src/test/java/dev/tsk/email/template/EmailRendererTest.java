package dev.tsk.email.template;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EmailRendererTest {

    record User(String name, String city) {}

    private final TemplateSchemaRegistry registry = new TemplateSchemaRegistry(java.util.List.of(() -> java.util.List.of(
            TemplateSchema.builder("GREETING", "greeting")
                    .requiredText("user.name", "name").text("user.city", "city").requiredUrl("link", "link").build())));
    private final EmailRenderer renderer = new EmailRenderer(new ClasspathTemplateSource(),
            new TskEmailLayout(new Branding("My <App>", "#ff0000", "https://app.test/help")), registry);

    private Map<String, Object> ctx(String name, String city, String link) {
        return TemplateContext.builder().put("user", new User(name, city)).put("link", link).build();
    }

    @Test
    void rendersBodyInsideTheFixedLayout() {
        RenderedEmail e = renderer.render("GREETING", ctx("Alice", "Pune", "https://app.test/go?a=1&b=2"));
        assertThat(e.subject()).isEqualTo("Welcome Alice");
        assertThat(e.html()).contains("My &lt;App&gt;").contains("#ff0000").contains("Hello Alice").contains("City: Pune")
                .contains("href=\"https://app.test/go?a=1&amp;b=2\"").contains("https://app.test/help").contains("Sent by My &lt;App&gt;");
        assertThat(e.text()).startsWith("My <App>").contains("Hello Alice").contains("Open: https://app.test/go?a=1&b=2").contains("Sent by My <App>");
    }

    @Test
    void optionalValuesAndBlocksDisappear() {
        RenderedEmail e = renderer.render("GREETING", ctx("Alice", null, "https://app.test/go"));
        assertThat(e.html()).doesNotContain("City:");
    }

    @Test
    void escapesValuesFromUsers() {
        RenderedEmail e = renderer.render("GREETING", ctx("<script>alert(1)</script>", null, "https://app.test/go"));
        assertThat(e.html()).doesNotContain("<script>").contains("&lt;script&gt;");
    }

    @Test
    void layoutExtrasAreAddedToHtmlAndText() {
        RenderedEmail e = renderer.render("GREETING", ctx("Alice", null, "https://app.test/go"),
                new LayoutExtras("Stop these: <a href=\"https://app.test/u\">unsubscribe</a>", "Stop these: https://app.test/u"));
        assertThat(e.html()).contains("Stop these: <a href=\"https://app.test/u\">unsubscribe</a>");
        assertThat(e.text()).contains("Stop these: https://app.test/u");
    }

    @Test
    void requiredValuesAndLinksAreEnforced() {
        assertThatThrownBy(() -> renderer.render("GREETING", ctx(null, null, "https://app.test/go")))
                .isInstanceOf(TemplateRenderException.class).hasMessageContaining("user.name");
        assertThatThrownBy(() -> renderer.render("GREETING", ctx("A", null, "javascript:alert(1)")))
                .isInstanceOf(TemplateRenderException.class).hasMessageNotContaining("alert");
        assertThatThrownBy(() -> renderer.render("MISSING", Map.of())).isInstanceOf(TemplateRenderException.class);
    }

    @Test
    void textIsDerivedFromHtmlWhenMissing() {
        EmailTemplate htmlOnly = new EmailTemplate("GREETING", "Hi {{user.name}}", "<p>Hello <b>{{user.name}}</b></p><p><a href=\"{{link}}\">Open</a></p>", null);
        RenderedEmail e = renderer.render(htmlOnly, ctx("Al & Bo", null, "https://app.test/go"), LayoutExtras.NONE);
        assertThat(e.text()).contains("Hello Al & Bo").contains("Open (https://app.test/go)").doesNotContain("<b>", "<p>", "</a>");
    }

    @Test
    void knowsWhichTemplatesExist() {
        assertThat(renderer.hasTemplate("GREETING")).isTrue();
        assertThat(renderer.hasTemplate("MISSING")).isFalse();
    }

    @Test
    void toStringHidesBodies() {
        RenderedEmail e = renderer.render("GREETING", ctx("Alice", null, "https://app.test/go?token=SECRET"));
        assertThat(e.toString()).doesNotContain("SECRET");
    }
}
