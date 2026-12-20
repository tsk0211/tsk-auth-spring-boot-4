package dev.tsk.auth.mailer;

import dev.tsk.auth.mailer.invitation.InvitationApi;
import dev.tsk.auth.mailer.template.EmailTemplateAdminApi;
import dev.tsk.auth.mailer.unsubscribe.OptOutApi;
import dev.tsk.email.autoconfigure.TskEmailAutoConfiguration;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.mail.autoconfigure.MailSenderAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The opt-out, invitation and email-template endpoints are registered in a web application. Each controller sits in a
 * nested configuration, which Spring processes before the enclosing class's service beans; a condition on the service
 * therefore never matched and none of the three endpoints existed (an email's unsubscribe link answered 405).
 */
class MailerEndpointsTest {

    private static final String SECRET = java.util.Base64.getEncoder().encodeToString("master-secret-master-secret-1234".getBytes());

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(MailSenderAutoConfiguration.class, TskEmailAutoConfiguration.class, MailerAutoConfiguration.class))
            .withUserConfiguration(MailerAutoConfigurationTest.Host.class)
            .withPropertyValues("tsk.email.provider=smtp", "tsk.email.from-address=noreply@app.test", "spring.mail.host=localhost",
                    "tsk.auth.jwt.master-secret=" + SECRET, "tsk.auth.email-verification.url-base=https://app.test",
                    "tsk.auth.email.unsubscribe.page-url=https://app.test/unsubscribe");

    @Test
    void allThreeEndpointsAreRegistered() {
        runner.run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(OptOutApi.class);
            assertThat(ctx).hasSingleBean(InvitationApi.class);
            assertThat(ctx).hasSingleBean(EmailTemplateAdminApi.class);
        });
    }

    @Test
    void switchingAFeatureOffRemovesOnlyItsEndpoint() {
        runner.withPropertyValues("tsk.auth.email.invitation.enabled=false").run(ctx -> {
            assertThat(ctx).doesNotHaveBean(InvitationApi.class);
            assertThat(ctx).hasSingleBean(OptOutApi.class);
        });
        runner.withPropertyValues("tsk.auth.email.unsubscribe.enabled=false").run(ctx -> {
            assertThat(ctx).doesNotHaveBean(OptOutApi.class);
            assertThat(ctx).hasSingleBean(InvitationApi.class);
        });
    }
}
