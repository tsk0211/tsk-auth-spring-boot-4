package dev.tsk.payments.autoconfigure;

import dev.tsk.payments.port.PaymentAccess;
import dev.tsk.payments.port.PaymentStore;
import dev.tsk.payments.process.PaymentWebhookHandler;
import dev.tsk.payments.service.PaymentService;
import dev.tsk.payments.service.PaymentsToggle;
import dev.tsk.payments.web.PaymentAdminApi;
import dev.tsk.payments.web.PaymentApi;
import dev.tsk.payments.web.PaymentWebhookApi;
import dev.tsk.payments.web.TskPaymentAccess;
import dev.tsk.payments.web.TskPaymentAdminController;
import dev.tsk.payments.web.TskPaymentController;
import dev.tsk.payments.web.TskPaymentWebhookController;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** The HTTP endpoints, in a servlet application with Spring Security on the classpath. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(name = {"org.springframework.web.bind.annotation.RestController",
        "org.springframework.security.core.Authentication"})
class TskPaymentsWebConfiguration {

    @Bean
    @ConditionalOnMissingBean
    PaymentAccess tskPaymentAccess(TskPaymentsProperties props) {
        return new TskPaymentAccess(props.getAdmin().getAuthorities());
    }

    @Bean
    @ConditionalOnMissingBean(PaymentApi.class)
    TskPaymentController tskPaymentController(PaymentService payments, PaymentAccess access, PaymentsToggle toggle,
                                              TskPaymentsProperties props) {
        return new TskPaymentController(payments, access, toggle, props.getMethods(), props.getQr().isEnabled(), props.getDefaultCurrency());
    }

    @Bean
    @ConditionalOnMissingBean(PaymentWebhookApi.class)
    TskPaymentWebhookController tskPaymentWebhookController(PaymentWebhookHandler handler, TskPaymentsProperties props) {
        return new TskPaymentWebhookController(handler, props.getWebhook().getMaxBodySize());
    }

    @Bean
    @ConditionalOnMissingBean(PaymentAdminApi.class)
    @ConditionalOnProperty(prefix = "tsk.payments.admin", name = "enabled", havingValue = "true")
    TskPaymentAdminController tskPaymentAdminController(ObjectProvider<PaymentStore> store, PaymentsToggle toggle, PaymentAccess access) {
        return new TskPaymentAdminController(store.getObject(), toggle, access);
    }
}
