package dev.tsk.payments.web;

import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.service.TskPaymentsToggle;
import dev.tsk.payments.spi.PaymentEventType;
import dev.tsk.payments.spi.PaymentProviderException;
import dev.tsk.payments.store.InMemoryPaymentSettingStore;
import dev.tsk.payments.support.PaymentsFixture;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;

import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** The buyer, admin and webhook endpoints: who may call them, and what each failure turns into. */
class TskPaymentControllersTest {

    private final PaymentsFixture f = PaymentsFixture.single();
    private final TskPaymentAccess access = new TskPaymentAccess(List.of("ROLE_ADMIN", "plan:write"));
    private final TskPaymentsToggle toggle = new TskPaymentsToggle(true, true, new InMemoryPaymentSettingStore());
    private final TskPaymentController buyer = new TskPaymentController(f.service, access, toggle,
            EnumSet.of(PaymentMethod.CARD, PaymentMethod.UPI), true, "INR");
    private final TskPaymentAdminController admin = new TskPaymentAdminController(f.store, toggle, access);

    private static Authentication user(String name, String... authorities) {
        return UsernamePasswordAuthenticationToken.authenticated(name, "n/a", AuthorityUtils.createAuthorityList(authorities));
    }

    private static final Authentication ANN = user("ann");
    private static final Authentication BOSS = user("boss", "ROLE_ADMIN");
    private static final Principal NOBODY = new AnonymousAuthenticationToken("k", "anonymousUser",
            AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

    private static String error(ResponseEntity<?> r) {
        return String.valueOf(((Map<?, ?>) r.getBody()).get("error"));
    }

    private PaymentView buy(String pack) {
        ResponseEntity<?> r = buyer.create(new PaymentApi.CreateBody("credits", pack, 1, null, null, PaymentFlow.CHECKOUT), ANN);
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        return (PaymentView) r.getBody();
    }

    @Test
    void aBuyerCreatesReadsListsAndCancelsTheirOwnPayment() {
        PaymentView p = buy("5");
        assertThat(p.amountMinor()).isEqualTo(500);
        assertThat(p.checkoutUrl()).isNotNull();
        assertThat(p.clientData()).containsEntry("publicKey", "fake_pk");

        assertThat(((PaymentView) buyer.get(p.id(), ANN).getBody()).status()).isEqualTo("PENDING");
        assertThat((List<?>) buyer.history(10, ANN).getBody()).hasSize(1);
        PaymentView cancelled = (PaymentView) buyer.cancel(p.id(), ANN).getBody();
        assertThat(cancelled.status()).isEqualTo("CANCELLED");
        assertThat(cancelled.checkoutUrl()).as("a closed payment shows no link").isNull();
    }

    @Test
    void someoneElsesOrAnUnknownPaymentIsNotFound() {
        PaymentView p = buy("5");
        assertThat(buyer.get(p.id(), user("bob")).getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(error(buyer.cancel("nope", ANN))).isEqualTo("unknown_payment");
    }

    @Test
    void theBuyerEndpointsNeedASignedInUser() {
        assertThat(buyer.create(null, NOBODY).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(buyer.history(5, null).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(buyer.options(() -> "plain principal").getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(buyer.get("x", null).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(buyer.cancel("x", null).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(buyer.create(null, user(" ")).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void badRequestsGatewayErrorsAndASwitchedOffShopEachGetTheirOwnStatus() {
        assertThat(error(buyer.create(null, ANN))).isEqualTo("item_required");
        assertThat(buyer.create(new PaymentApi.CreateBody("credits", "abc", 1, null, null, null), ANN).getStatusCode())
                .isIn(HttpStatus.BAD_REQUEST, HttpStatus.NOT_FOUND);

        f.provider(0).failCreate = new PaymentProviderException("down", false);
        assertThat(error(buyer.create(new PaymentApi.CreateBody("credits", "5", 1, null, null, null), ANN)))
                .isEqualTo("gateway_error");
        f.provider(0).failCreate = null;

        PaymentView p = buy("5");
        buyer.cancel(p.id(), ANN);
        assertThat(buyer.cancel(p.id(), ANN).getStatusCode()).isIn(HttpStatus.OK, HttpStatus.CONFLICT);
    }

    @Test
    void optionsListWhatTheBuyerCanUse() {
        @SuppressWarnings("unchecked")
        Map<String, Object> out = (Map<String, Object>) buyer.options(ANN).getBody();
        assertThat(out).containsEntry("acceptingPayments", true).containsEntry("defaultCurrency", "INR");
        assertThat(out.get("flows")).isEqualTo(java.util.Set.of(PaymentFlow.CHECKOUT, PaymentFlow.QR));
        TskPaymentController noQr = new TskPaymentController(f.service, access, toggle, EnumSet.of(PaymentMethod.CARD), false, "USD");
        assertThat(((Map<?, ?>) noQr.options(ANN).getBody()).get("flows")).isEqualTo(java.util.Set.of(PaymentFlow.CHECKOUT));
    }

    @Test
    void anAdminSwitchesPaymentsAndLooksPaymentsUp() {
        PaymentView p = buy("5");
        assertThat((Object) ((Map<?, ?>) admin.settings(BOSS).getBody()).get("switchable")).isEqualTo(true);
        admin.updateSettings(new PaymentAdminApi.SettingsBody(false), BOSS);
        assertThat(toggle.acceptingPayments()).isFalse();
        admin.updateSettings(null, BOSS);
        assertThat(toggle.acceptingPayments()).as("cleared back to the default").isTrue();

        assertThat((List<?>) admin.byStatus("pending", 0, BOSS).getBody()).singleElement()
                .satisfies(v -> assertThat(((AdminPaymentView) v).buyerId()).isEqualTo("ann"));
        assertThat(error(admin.byStatus("lost", 10, BOSS))).isEqualTo("unknown_status");
        assertThat(((AdminPaymentView) admin.payment(p.id(), BOSS).getBody()).mode()).isEqualTo("TEST");
        assertThat(admin.payment("nope", BOSS).getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat((List<?>) admin.buyer("ann", 999, BOSS).getBody()).hasSize(1);

        TskPaymentAdminController fixed = new TskPaymentAdminController(f.store,
                new TskPaymentsToggle(false, true, null), access);
        assertThat(error(fixed.updateSettings(new PaymentAdminApi.SettingsBody(true), BOSS))).isEqualTo("runtime_toggle_off");
    }

    @Test
    void onlyHoldersOfAnAdminAuthorityReachTheAdminEndpoints() {
        for (ResponseEntity<?> r : List.of(admin.settings(ANN), admin.updateSettings(null, ANN), admin.byStatus("PAID", 5, ANN),
                admin.payment("x", NOBODY), admin.buyer("ann", 5, null))) {
            assertThat(r.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        }
        assertThat(new TskPaymentAccess(null).canAdminister(BOSS)).as("no admin authorities configured").isFalse();
        assertThat(access.canAdminister(user("planner", "plan:write"))).isTrue();
        Authentication notYet = new UsernamePasswordAuthenticationToken("ann", "pw");
        assertThat(access.buyerId(notYet)).isNull();
    }

    @Test
    void aWebhookIsHandledOrRefusedWithTheRightStatus() throws Exception {
        TskPaymentWebhookController hooks = new TskPaymentWebhookController(f.webhooks, 10);
        var p = f.service.createPayment("ann", new dev.tsk.payments.service.CreatePaymentRequest("credits", "5", 1, null, null,
                PaymentFlow.CHECKOUT)).payment();
        f.provider(0).markPaidAtGateway(p.providerOrderId(), "pay_1", "INR", 500);
        var signed = f.provider(0).webhook(PaymentEventType.SUCCEEDED, "ev1", p.providerOrderId(), "pay_1", "INR", 500,
                f.clock.instant());

        ResponseEntity<?> ok = hooks.receive("fake", request(signed.body(), signed.headers()));
        assertThat(ok.getStatusCode()).as(String.valueOf(ok.getBody())).isEqualTo(HttpStatus.OK);
        assertThat(f.store.find(p.id()).orElseThrow().status().name()).isEqualTo("PAID");

        assertThat(hooks.receive("fake", request(signed.body(), Map.of("X-Sig", "00"))).getStatusCode().is4xxClientError()).isTrue();
        assertThat(hooks.receive("fake", request("x".repeat(2000), Map.of())).getStatusCode()).isEqualTo(HttpStatus.PAYLOAD_TOO_LARGE);
        MockHttpServletRequest noLength = new MockHttpServletRequest() {
            @Override public long getContentLengthLong() { return -1; }
        };
        noLength.setContent("y".repeat(2000).getBytes(StandardCharsets.UTF_8));
        assertThat(hooks.receive("fake", noLength).getStatusCode()).as("too long without a declared length")
                .isEqualTo(HttpStatus.PAYLOAD_TOO_LARGE);

        TskPaymentWebhookController failing = new TskPaymentWebhookController((provider, req) -> {
            throw new IllegalStateException("db down");
        }, 4096);
        assertThat(error(failing.receive("fake", request("{}", Map.of())))).isEqualTo("retry_later");

        MockHttpServletRequest unreadable = new MockHttpServletRequest() {
            @Override
            public jakarta.servlet.ServletInputStream getInputStream() {
                return new jakarta.servlet.ServletInputStream() {
                    @Override public boolean isFinished() { return false; }
                    @Override public boolean isReady() { return true; }
                    @Override public void setReadListener(jakarta.servlet.ReadListener l) { }
                    @Override public int read() throws java.io.IOException { throw new java.io.IOException("reset"); }
                };
            }
        };
        assertThat(error(hooks.receive("fake", unreadable))).isEqualTo("unreadable_body");
    }

    private static MockHttpServletRequest request(String body, Map<String, String> headers) {
        MockHttpServletRequest r = new MockHttpServletRequest("POST", "/webhooks");
        r.setContent(body.getBytes(StandardCharsets.UTF_8));
        headers.forEach(r::addHeader);
        return r;
    }

    @Test
    void errorsWithoutACodeUseTheStatusName() {
        assertThat(error(PaymentErrors.error(HttpStatus.CONFLICT, null))).isEqualTo("conflict");
        assertThat(PaymentErrors.run(() -> { throw new java.util.NoSuchElementException("gone"); }).getStatusCode())
                .isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(PaymentErrors.run(() -> { throw new IllegalStateException("already_paid"); }).getStatusCode())
                .isEqualTo(HttpStatus.CONFLICT);
    }
}
