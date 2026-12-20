package dev.tsk.email.template;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class TemplateValidatorTest {

    private final TemplateSchema schema = TemplateSchema.builder("VERIFY", "verification")
            .text("user.name", "name").url("link", "verification link").text("code", "6-digit code")
            .requireAnyOf("link", "code").build();

    private static EmailTemplate t(String subject, String html, String text) {
        return new EmailTemplate("VERIFY", subject, html, text);
    }

    @Test
    void acceptsAGoodTemplate() {
        assertThat(TemplateValidator.validate(t("Hi {{user.name}}", "<p>{{#if user.name}}Hi{{/if}} <a href=\"{{link}}\">go</a></p>", "Open {{link}}"), schema)).isEmpty();
    }

    @Test
    void codeAloneSatisfiesTheLinkOrCodeRule() {
        assertThat(TemplateValidator.validate(t("Code", null, "Your code is {{code}}"), schema)).isEmpty();
    }

    @Test
    void flagsMissingRequiredContent() {
        List<String> problems = TemplateValidator.validate(t("Hi", "<p>Welcome</p>", "Welcome"), schema);
        assertThat(problems).hasSize(2).allMatch(p -> p.contains("{{link}}") && p.contains("{{code}}"));
    }

    @Test
    void flagsUnknownPlaceholders() {
        assertThat(TemplateValidator.validate(t("Hi {{user.secret}}", "<p>{{link}} {{user.passwordHash}}</p>", null), schema))
                .anyMatch(p -> p.contains("{{user.secret}}")).anyMatch(p -> p.contains("{{user.passwordHash}}"));
    }

    @Test
    void flagsBrokenStructure() {
        assertThat(TemplateValidator.validate(t("Hi", "{{#if link}}x {{link}}", null), schema)).anyMatch(p -> p.contains("unbalanced"));
        assertThat(TemplateValidator.validate(t("Hi", "{{#if link}}{{#if code}}x{{/if}}{{link}}{{/if}}", null), schema)).anyMatch(p -> p.contains("nests"));
        assertThat(TemplateValidator.validate(t("Hi", "{{ link }} {{broken", null), schema)).anyMatch(p -> p.contains("malformed"));
        assertThat(TemplateValidator.validate(t("Hi", "{{{link}}}", null), schema)).anyMatch(p -> p.contains("malformed"));
    }

    @Test
    void flagsUnsafeHtml() {
        for (String html : new String[]{"<script>x</script>{{link}}", "<a href=\"javascript:x\">{{link}}</a>", "<img src=x onerror=alert(1)>{{link}}", "<form action=x>{{link}}</form>"}) {
            assertThat(TemplateValidator.validate(t("Hi", html, null), schema)).as(html).anyMatch(p -> p.contains("disallowed"));
        }
    }

    @Test
    void flagsSizeAndSubjectLineBreaks() {
        assertThat(TemplateValidator.validate(t("x".repeat(201), "{{link}}", null), schema)).anyMatch(p -> p.contains("Subject is longer"));
        assertThat(TemplateValidator.validate(t("a\nb", "{{link}}", null), schema)).anyMatch(p -> p.contains("single line"));
        assertThat(TemplateValidator.validate(t("Hi", "{{link}}" + "x".repeat(TemplateValidator.MAX_HTML), null), schema)).anyMatch(p -> p.contains("HTML body is longer"));
    }
}
