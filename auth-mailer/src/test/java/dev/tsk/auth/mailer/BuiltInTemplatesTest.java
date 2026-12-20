package dev.tsk.auth.mailer;

import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.notify.EventSeverityPolicy;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.email.template.ClasspathTemplateSource;
import dev.tsk.email.template.EmailRenderer;
import dev.tsk.email.template.EmailTemplate;
import dev.tsk.email.template.LayoutExtras;
import dev.tsk.email.template.RenderedEmail;
import dev.tsk.email.template.TemplateSchema;
import dev.tsk.email.template.TemplateValidator;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class BuiltInTemplatesTest {

    private final ClasspathTemplateSource source = new ClasspathTemplateSource();
    private final EmailRenderer renderer = new EmailRenderer(source, Fixtures.layout(), Fixtures.registry());

    @Test
    void everyMessageHasABuiltInTemplate() {
        for (TemplateSchema s : MailTemplates.allSchemas()) {
            assertThat(source.find(s.key())).as(s.key()).isPresent();
        }
    }

    @Test
    void everyBuiltInTemplatePassesItsOwnValidation() {
        for (TemplateSchema s : MailTemplates.allSchemas()) {
            EmailTemplate t = source.find(s.key()).orElseThrow();
            assertThat(TemplateValidator.validate(t, s)).as(s.key()).isEmpty();
        }
    }

    @Test
    void everyBuiltInTemplateRendersWithSampleDataInHtmlAndText() {
        for (TemplateSchema s : MailTemplates.allSchemas()) {
            RenderedEmail e = renderer.render(s.key(), MailTemplates.sampleContext(s.key(), "My App"), LayoutExtras.NONE);
            assertThat(e.subject()).as(s.key()).isNotBlank().doesNotContain("{{");
            assertThat(e.html()).as(s.key()).doesNotContain("{{").doesNotContain("}}").contains("My App");
            assertThat(e.text()).as(s.key()).doesNotContain("{{").doesNotContain("}}");
        }
    }

    @Test
    void everyRatedEventCanBeMailedEitherWithItsOwnTemplateOrTheFallback() {
        EventSeverityPolicy policy = new EventSeverityPolicy();
        for (EventType t : EventType.values()) {
            if (!policy.severityOf(t).atLeast(EventSeverity.LOW)) continue;
            String key = source.find(t.name()).isPresent() ? t.name() : MailTemplates.SECURITY_EVENT;
            RenderedEmail e = renderer.render(key, MailTemplates.sampleContext(key, "My App"), LayoutExtras.NONE);
            assertThat(e.subject()).as(t.name()).isNotBlank().doesNotContain("{{");
        }
    }

    @Test
    void theNewDeviceMailReadsLikeAGoogleOne() {
        Map<String, Object> ctx = MailTemplates.sampleContext("NEW_DEVICE_LOGIN", "My App");
        RenderedEmail e = renderer.render("NEW_DEVICE_LOGIN", ctx, LayoutExtras.NONE);
        assertThat(e.subject()).isEqualTo("New sign-in to your My App account");
        assertThat(e.text()).contains("Chrome on Windows").contains("Near: Pune, Maharashtra, India").contains("203.0.113.7")
                .contains("change your password and sign out your other devices");
    }

    @Test
    void theWelcomeMailSaysTheAccountIsReady() {
        RenderedEmail e = renderer.render("USER_CREATED", MailTemplates.sampleContext("USER_CREATED", "My App"), LayoutExtras.NONE);
        assertThat(e.subject()).isEqualTo("Welcome to My App");
        assertThat(e.text()).contains("registered and ready to use").contains("all the features My App provides");
    }

    @Test
    void verificationMailCarriesTheLinkAndTheCode() {
        RenderedEmail e = renderer.render("VERIFY_EMAIL", MailTemplates.sampleContext("VERIFY_EMAIL", "My App"), LayoutExtras.NONE);
        assertThat(e.text()).contains("https://app.example.com/preview/link?token=sample").contains("123456").contains("24 hours");
    }

    @Test
    void sampleDataCoversEveryDeclaredField() {
        // A new schema field without sample data would preview as an empty gap: catch it here.
        for (TemplateSchema s : MailTemplates.allSchemas()) {
            Map<String, Object> ctx = MailTemplates.sampleContext(s.key(), "My App");
            for (TemplateSchema.Field f : s.fields()) {
                assertThat(dev.tsk.email.template.TemplateEngine.resolve(ctx, f.path())).as(s.key() + " " + f.path()).isNotNull();
            }
        }
    }

    @Test
    void describeNeverReturnsNullAndHumanisesUnknownEvents() {
        for (EventType t : EventType.values()) {
            String[] text = MailTemplates.describe(t);
            assertThat(text).hasSize(2);
            assertThat(text[0]).isNotBlank();
            assertThat(text[1]).isNotBlank();
        }
        assertThat(List.of(MailTemplates.describe(EventType.SUBSCRIPTION_STARTED))).isNotEmpty();
    }
}
