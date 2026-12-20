package dev.tsk.auth.mailer;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.EmailTemplateRecord;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.mailer.template.EmailTemplateAdminService;
import dev.tsk.auth.mailer.template.EmailTemplateAdminService.Status;
import dev.tsk.auth.mailer.template.StoreTemplateSource;
import dev.tsk.email.template.ChainedTemplateSource;
import dev.tsk.email.template.ClasspathTemplateSource;
import dev.tsk.email.template.LayoutExtras;
import dev.tsk.email.template.RenderedEmail;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class EmailTemplateAdminServiceTest {

    private static final String GOOD_HTML = "<p>Hi {{user.name}}, <a href=\"{{link}}\">verify now</a></p>";

    private final Fixtures.MutableClock clock = new Fixtures.MutableClock(Instant.parse("2026-10-02T10:00:00Z"));
    private final Fixtures.MemoryTemplateStore store = new Fixtures.MemoryTemplateStore();
    private final Fixtures.RecordingSender sender = new Fixtures.RecordingSender();
    private final List<AuthEvent> events = new ArrayList<>();
    private StoreTemplateSource live;
    private MailRenderer renderer;
    private EmailTemplateAdminService service;
    private BaseUser owner;

    @BeforeEach
    void setUp() {
        live = new StoreTemplateSource(store, clock);
        renderer = Fixtures.renderer(live);
        owner = Fixtures.user("owner", "owner@example.com", "The Owner", true);
        service = new EmailTemplateAdminService(store, Fixtures.registry(), new ChainedTemplateSource(List.of(new ClasspathTemplateSource())),
                renderer.live()::render, Fixtures.mail(sender, Fixtures.props(), clock), sender, Fixtures.BRANDING,
                Fixtures.userStore(owner), events::add, live, clock);
    }

    private RenderedEmail renderVerify() {
        return renderer.render("VERIFY_EMAIL", MailTemplates.sampleContext("VERIFY_EMAIL", "My App"), LayoutExtras.NONE);
    }

    @Test
    void listsEveryMessageWithItsState() {
        var rows = service.overview();
        assertThat(rows).extracting(r -> r.get("key")).contains("VERIFY_EMAIL", "NEW_DEVICE_LOGIN", "SECURITY_EVENT", "PASSWORD_RESET");
        assertThat(rows).allSatisfy(r -> assertThat(r.get("hasBuiltIn")).isEqualTo(true));
        assertThat(service.schemas()).hasSameSizeAs(rows);
    }

    @Test
    void aValidDraftIsSavedAndAudited() {
        var r = service.saveDraft("VERIFY_EMAIL", "Confirm {{app.name}}", GOOD_HTML, null, "owner");
        assertThat(r.status()).isEqualTo(Status.OK);
        assertThat(r.record().getVersion()).isEqualTo(1);
        assertThat(events).hasSize(1);
        assertThat(events.get(0).type()).isEqualTo(EventType.EMAIL_TEMPLATE_UPDATED);
        assertThat(events.get(0).userId()).isEqualTo("owner");
        assertThat(events.get(0).metadata()).containsEntry("template", "VERIFY_EMAIL").containsEntry("version", "1");
        // A draft is not live.
        assertThat(renderVerify().subject()).isEqualTo("Verify your email for My App");
    }

    @Test
    void invalidDraftsAreRefusedWithPlainReasons() {
        assertThat(service.saveDraft("NOPE", "s", GOOD_HTML, null, "owner").status()).isEqualTo(Status.UNKNOWN_TEMPLATE);

        var missingLink = service.saveDraft("VERIFY_EMAIL", "Hi", "<p>Welcome</p>", null, "owner");
        assertThat(missingLink.status()).isEqualTo(Status.INVALID);
        assertThat(missingLink.problems()).anyMatch(p -> p.contains("{{link}}"));

        var unknown = service.saveDraft("VERIFY_EMAIL", "Hi {{user.passwordHash}}", GOOD_HTML, null, "owner");
        assertThat(unknown.status()).isEqualTo(Status.INVALID);
        assertThat(unknown.problems()).anyMatch(p -> p.contains("user.passwordHash"));

        assertThat(service.saveDraft("VERIFY_EMAIL", " ", GOOD_HTML, null, "owner").status()).isEqualTo(Status.INVALID);
        assertThat(service.saveDraft("VERIFY_EMAIL", "s", " ", " ", "owner").status()).isEqualTo(Status.INVALID);
        assertThat(service.saveDraft("VERIFY_EMAIL", "s", "<script>x</script>{{link}}", null, "owner").status()).isEqualTo(Status.INVALID);
        assertThat(store.rows).isEmpty();
        assertThat(events).isEmpty();
    }

    @Test
    void publishingMakesTheEditLiveAndRecordsIt() {
        service.saveDraft("VERIFY_EMAIL", "Confirm {{app.name}}", GOOD_HTML, null, "owner");
        var published = service.publish("VERIFY_EMAIL", null, "owner");
        assertThat(published.status()).isEqualTo(Status.OK);
        assertThat(renderVerify().subject()).isEqualTo("Confirm My App");
        assertThat(renderVerify().html()).contains("verify now").contains("My App");   // body edited, fixed header still there
        assertThat(events).extracting(AuthEvent::type).containsExactly(EventType.EMAIL_TEMPLATE_UPDATED, EventType.EMAIL_TEMPLATE_PUBLISHED);
        assertThat(events.get(1).metadata()).containsEntry("action", "published");
    }

    @Test
    void theFixedFooterSurvivesAnyEdit() {
        service.saveDraft("NEW_DEVICE_LOGIN", "New sign-in", "<p>Someone signed in.</p>", null, "owner");
        service.publish("NEW_DEVICE_LOGIN", null, "owner");
        var footer = Fixtures.mail(sender, Fixtures.props(), clock).footerForKey("NEW_DEVICE_LOGIN", "u1");
        RenderedEmail e = renderer.render("NEW_DEVICE_LOGIN", MailTemplates.sampleContext("NEW_DEVICE_LOGIN", "My App"), footer);
        assertThat(e.html()).contains("Someone signed in.").contains("Unsubscribe from these emails").contains("Sent by My App");
    }

    @Test
    void rollbackRepublishesAnEarlierVersion() {
        service.saveDraft("VERIFY_EMAIL", "First", GOOD_HTML, null, "owner");
        service.publish("VERIFY_EMAIL", null, "owner");
        service.saveDraft("VERIFY_EMAIL", "Second", GOOD_HTML, null, "owner");
        service.publish("VERIFY_EMAIL", null, "owner");
        assertThat(renderVerify().subject()).isEqualTo("Second");

        var back = service.publish("VERIFY_EMAIL", 1, "owner");
        assertThat(back.status()).isEqualTo(Status.OK);
        assertThat(renderVerify().subject()).isEqualTo("First");
        assertThat(events.get(events.size() - 1).metadata()).containsEntry("action", "rolled-back");
        assertThat(service.publish("VERIFY_EMAIL", 99, "owner").status()).isEqualTo(Status.NOT_FOUND);
    }

    @Test
    void revertingGoesBackToTheBuiltInWording() {
        service.saveDraft("VERIFY_EMAIL", "Custom", GOOD_HTML, null, "owner");
        service.publish("VERIFY_EMAIL", null, "owner");
        assertThat(service.revertToBuiltIn("VERIFY_EMAIL", "owner").status()).isEqualTo(Status.OK);
        assertThat(renderVerify().subject()).isEqualTo("Verify your email for My App");
        assertThat(service.revertToBuiltIn("VERIFY_EMAIL", "owner").status()).isEqualTo(Status.NOT_FOUND);
    }

    @Test
    void publishRechecksTheContentInCaseTheRulesChanged() {
        // A row that bypassed validation (older release, direct edit): publishing still refuses it.
        EmailTemplateRecord bad = store.saveDraft("VERIFY_EMAIL", "s", "<p>no link</p>", null, "owner", clock.instant());
        var r = service.publish("VERIFY_EMAIL", bad.getVersion(), "owner");
        assertThat(r.status()).isEqualTo(Status.INVALID);
        assertThat(store.findPublished("VERIFY_EMAIL")).isEmpty();
    }

    @Test
    void aBrokenPublishedTemplateFallsBackToTheBuiltInInsteadOfLosingTheMail() {
        // Published row that references a field which does not exist: rendering fails, the built-in is used.
        store.saveDraft("VERIFY_EMAIL", "Hi {{nope}}", GOOD_HTML, null, "owner", clock.instant());
        store.publish("VERIFY_EMAIL", 1, "owner", clock.instant());
        assertThat(renderVerify().subject()).isEqualTo("Verify your email for My App");
    }

    @Test
    void detailShowsBuiltInLiveDraftAndHistory() {
        service.saveDraft("VERIFY_EMAIL", "One", GOOD_HTML, null, "owner");
        service.publish("VERIFY_EMAIL", null, "owner");
        service.saveDraft("VERIFY_EMAIL", "Two", GOOD_HTML, null, "owner");
        var d = service.detail("VERIFY_EMAIL").orElseThrow();
        assertThat(d).containsKeys("schema", "builtIn", "published", "draft", "versions");
        assertThat((List<?>) d.get("versions")).hasSize(2);
        assertThat(service.detail("NOPE")).isEmpty();
    }

    @Test
    void discardingADraft() {
        service.saveDraft("VERIFY_EMAIL", "One", GOOD_HTML, null, "owner");
        assertThat(service.deleteDraft("VERIFY_EMAIL", "owner").status()).isEqualTo(Status.OK);
        assertThat(service.deleteDraft("VERIFY_EMAIL", "owner").status()).isEqualTo(Status.NOT_FOUND);
        assertThat(service.deleteDraft("NOPE", "owner").status()).isEqualTo(Status.UNKNOWN_TEMPLATE);
    }

    @Test
    void previewUsesSampleDataAndCatchesMistakes() {
        var ok = service.preview("VERIFY_EMAIL", "Hello {{user.name}}", GOOD_HTML, null);
        assertThat(ok.status()).isEqualTo(Status.OK);
        assertThat(ok.email().subject()).isEqualTo("Hello Alex Sample");
        assertThat(ok.email().html()).contains("Hi Alex Sample").contains("https://app.example.com/preview/link?token=sample");

        assertThat(service.preview("VERIFY_EMAIL", "x", "<p>no link</p>", null).status()).isEqualTo(Status.INVALID);
        assertThat(service.preview("NOPE", "x", GOOD_HTML, null).status()).isEqualTo(Status.UNKNOWN_TEMPLATE);
        // With nothing supplied: the draft, else live, else built-in.
        assertThat(service.preview("VERIFY_EMAIL", null, null, null).email().subject()).isEqualTo("Verify your email for My App");
        service.saveDraft("VERIFY_EMAIL", "Draft subject", GOOD_HTML, null, "owner");
        assertThat(service.preview("VERIFY_EMAIL", null, null, null).email().subject()).isEqualTo("Draft subject");
    }

    @Test
    void aPreviewOfAnAlertShowsTheFixedFooter() {
        var p = service.preview("PASSWORD_CHANGED", null, null, null);
        assertThat(p.email().html()).contains("Security notice");
        var m = service.preview("NEW_DEVICE_LOGIN", null, null, null);
        assertThat(m.email().html()).contains("Unsubscribe from these emails");
    }

    @Test
    void aTestSendGoesOnlyToTheOwnerAndIsRateLimited() {
        assertThat(service.sendTest("VERIFY_EMAIL", "owner").status()).isEqualTo(Status.OK);
        assertThat(sender.sent).hasSize(1);
        assertThat(sender.last().primaryRecipient()).isEqualTo("owner@example.com");
        assertThat(sender.last().subject()).startsWith("[Test] ");
        assertThat(sender.last().text()).contains("Alex Sample");   // sample data, not real users

        assertThat(service.sendTest("VERIFY_EMAIL", "owner").status()).isEqualTo(Status.RATE_LIMITED);
        clock.advance(Duration.ofSeconds(21));
        assertThat(service.sendTest("VERIFY_EMAIL", "owner").status()).isEqualTo(Status.OK);
        assertThat(service.sendTest("NOPE", "owner").status()).isEqualTo(Status.UNKNOWN_TEMPLATE);
        assertThat(service.sendTest("VERIFY_EMAIL", null).status()).isEqualTo(Status.NOT_FOUND);
    }
}
