package dev.tsk.payments.autoconfigure;

import dev.tsk.payments.api.TskPayableResolver;
import dev.tsk.payments.api.TskPaymentListener;
import dev.tsk.payments.port.PaymentSettingStore;
import dev.tsk.payments.port.PaymentIdGenerator;
import dev.tsk.payments.port.PaymentStore;
import dev.tsk.payments.port.WebhookEventStore;
import dev.tsk.payments.process.PaymentEventPublisher;
import dev.tsk.payments.process.PaymentExpiryJob;
import dev.tsk.payments.process.PaymentSettler;
import dev.tsk.payments.process.PaymentWebhookHandler;
import dev.tsk.payments.process.TskPaymentEventPublisher;
import dev.tsk.payments.process.TskPaymentExpiryJob;
import dev.tsk.payments.process.TskPaymentSettler;
import dev.tsk.payments.process.TskPaymentWebhookHandler;
import dev.tsk.payments.service.PayableResolvers;
import dev.tsk.payments.service.PaymentMethodPolicy;
import dev.tsk.payments.service.PaymentProviderRouter;
import dev.tsk.payments.service.PaymentService;
import dev.tsk.payments.service.PaymentsToggle;
import dev.tsk.payments.service.TskPaymentMethodPolicy;
import dev.tsk.payments.service.TskPaymentProviderRouter;
import dev.tsk.payments.service.TskPaymentIdGenerator;
import dev.tsk.payments.service.TskPaymentService;
import dev.tsk.payments.service.TskPaymentsToggle;
import dev.tsk.payments.spi.PaymentProvider;
import dev.tsk.payments.spi.http.GatewayClient;
import dev.tsk.payments.spi.http.TskGatewayClient;
import dev.tsk.payments.store.InMemoryPaymentSettingStore;
import dev.tsk.payments.store.InMemoryPaymentStore;
import dev.tsk.payments.store.InMemoryWebhookEventStore;
import dev.tsk.payments.verify.PaymentVerifier;
import dev.tsk.payments.verify.TskPaymentVerifier;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Import;

import java.time.Clock;
import java.util.List;

/**
 * Wires tsk-payments when {@code tsk.payments.enabled=true}. Every bean is {@code @ConditionalOnMissingBean}: define your
 * own to replace it. Startup fails, with the fix in the message, when no store, no provider or no
 * {@link TskPayableResolver} is there, or when a provider's keys don't match {@code tsk.payments.mode}.
 */
@AutoConfiguration(afterName = {
        "dev.tsk.auth.adapter.jpa.JpaAdapterAutoConfiguration",
        "dev.tsk.auth.adapter.mongo.MongoAdapterAutoConfiguration",
        "dev.tsk.payments.razorpay.TskRazorpayAutoConfiguration",
        "dev.tsk.payments.stripe.TskStripeAutoConfiguration"})
@ConditionalOnProperty(prefix = "tsk.payments", name = "enabled", havingValue = "true")
@EnableConfigurationProperties(TskPaymentsProperties.class)
@Import({TskPaymentsWebConfiguration.class, TskRecurringConfiguration.class})
public class TskPaymentsAutoConfiguration {

    private static final Clock CLOCK = Clock.systemUTC();

    @Bean
    @ConditionalOnMissingBean(PaymentStore.class)
    @Conditional(OnMemoryPaymentStore.class)
    public PaymentStore tskInMemoryPaymentStore() {
        LoggerFactory.getLogger(TskPaymentsAutoConfiguration.class).warn("[tsk-payments] Payments are kept in memory "
                + "(tsk.payments.store=memory) and are lost on restart. Use this for tests only.");
        return new InMemoryPaymentStore();
    }

    @Bean
    @ConditionalOnMissingBean(WebhookEventStore.class)
    @Conditional(OnMemoryPaymentStore.class)
    public WebhookEventStore tskInMemoryWebhookEventStore() {
        return new InMemoryWebhookEventStore();
    }

    @Bean
    @ConditionalOnMissingBean(PaymentSettingStore.class)
    @Conditional(OnMemoryPaymentStore.class)
    public PaymentSettingStore tskInMemoryPaymentSettingStore() {
        return new InMemoryPaymentSettingStore();
    }

    @Bean
    @ConditionalOnMissingBean
    public GatewayClient tskGatewayClient(TskPaymentsProperties props) {
        return new TskGatewayClient(props.getGateway().getConnectTimeout(), props.getGateway().getReadTimeout());
    }

    @Bean
    @ConditionalOnMissingBean
    public PaymentsToggle tskPaymentsToggle(TskPaymentsProperties props, ObjectProvider<PaymentSettingStore> settings) {
        return new TskPaymentsToggle(props.isRuntimeToggle(), true, settings.getIfAvailable());
    }

    @Bean
    @ConditionalOnMissingBean
    public PaymentProviderRouter tskPaymentProviderRouter(TskPaymentsProperties props, List<PaymentProvider> providers) {
        providers.forEach(p -> p.checkMode(props.getMode()));
        List<TskPaymentProviderRouter.Rule> rules = props.getRouting().stream()
                .map(r -> new TskPaymentProviderRouter.Rule(r.getCurrency(), r.getMethod(), r.getFlow(), r.getProvider())).toList();
        return new TskPaymentProviderRouter(providers, rules, props.getDefaultProvider(), props.isFailover());
    }

    @Bean
    @ConditionalOnMissingBean
    public PaymentMethodPolicy tskPaymentMethodPolicy(TskPaymentsProperties props) {
        return new TskPaymentMethodPolicy(props.getMethods(), props.getQr().isEnabled());
    }

    @Bean
    @ConditionalOnMissingBean
    public PaymentEventPublisher tskPaymentEventPublisher(ObjectProvider<TskPaymentListener> listeners, ApplicationEventPublisher events) {
        return new TskPaymentEventPublisher(listeners.orderedStream().toList(), events);
    }

    @Bean
    @ConditionalOnMissingBean
    public PaymentSettler tskPaymentSettler(TskPaymentsProperties props, ObjectProvider<PaymentStore> store, PaymentEventPublisher publisher) {
        return new TskPaymentSettler(require(store), publisher, props.getRefunds().isRevokeOnPartial(),
                props.getRefunds().isRevokeOnDispute(), CLOCK);
    }

    @Bean
    @ConditionalOnMissingBean
    public PaymentIdGenerator tskPaymentIdGenerator() {
        return new TskPaymentIdGenerator();
    }

    @Bean
    @ConditionalOnMissingBean
    public PaymentService tskPaymentService(TskPaymentsProperties props, ObjectProvider<PaymentStore> store,
                                            ObjectProvider<TskPayableResolver> resolvers, PaymentProviderRouter router,
                                            PaymentMethodPolicy methods, PaymentsToggle toggle, PaymentEventPublisher publisher,
                                            PaymentIdGenerator ids) {
        PayableResolvers all = new PayableResolvers(resolvers.orderedStream().toList());
        if (all.isEmpty()) {
            throw new IllegalStateException("[tsk-payments] tsk.payments.enabled=true but there is no TskPayableResolver bean: "
                    + "implement one to say what can be bought and for how much (or set tsk.payments.subscription-bridge=true "
                    + "with tsk-auth's subscription module to sell plans).");
        }
        var c = props.getCheckout();
        return new TskPaymentService(require(store), all, router, methods, toggle, publisher,
                new TskPaymentService.Options(props.getDefaultCurrency(), props.getMode(), c.getExpiry(), props.getQr().getExpiry(),
                        c.getMaxOpenPerBuyer(), c.getSuccessUrl(), c.getFailureUrl()), ids, CLOCK);
    }

    @Bean
    @ConditionalOnMissingBean
    public PaymentVerifier tskPaymentVerifier(TskPaymentsProperties props, PaymentProviderRouter router,
                                              ObjectProvider<PaymentStore> store, ObjectProvider<WebhookEventStore> events) {
        WebhookEventStore seen = events.getIfAvailable();
        if (seen == null) throw new IllegalStateException(missing("WebhookEventStore", props.getStore()));
        var w = props.getWebhook();
        return new TskPaymentVerifier(router, require(store), seen, w.getTolerance(), w.getProcessingTimeout(), w.isGatewayRecheck(), CLOCK);
    }

    @Bean
    @ConditionalOnMissingBean
    public PaymentWebhookHandler tskPaymentWebhookHandler(PaymentVerifier verifier, PaymentSettler settler,
                                                          ObjectProvider<WebhookEventStore> events) {
        return new TskPaymentWebhookHandler(verifier, settler, events.getObject(), CLOCK);
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "tsk.payments.expiry-job", name = "enabled", havingValue = "true", matchIfMissing = true)
    public PaymentExpiryJob tskPaymentExpiryJob(TskPaymentsProperties props, ObjectProvider<PaymentStore> store,
                                                PaymentProviderRouter router, PaymentSettler settler) {
        var j = props.getExpiryJob();
        return new TskPaymentExpiryJob(require(store), router, settler, j.getInterval(), j.getBatchSize(), CLOCK);
    }

    private static PaymentStore require(ObjectProvider<PaymentStore> store) {
        PaymentStore s = store.getIfAvailable();
        if (s == null) throw new IllegalStateException(missing("PaymentStore", null));
        return s;
    }

    private static String missing(String what, String store) {
        return "[tsk-payments] tsk.payments.enabled=true but there is no " + what + ": add tsk-auth's auth-adapter-mongo "
                + "(tsk.payments.store=auto or mongo) or auth-adapter-jpa (tsk.payments.store=jpa), set tsk.payments.store=memory "
                + "for tests, or define your own bean." + (store == null ? "" : " Current tsk.payments.store=" + store);
    }
}
