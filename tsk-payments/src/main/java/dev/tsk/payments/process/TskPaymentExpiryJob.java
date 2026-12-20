package dev.tsk.payments.process;

import dev.tsk.payments.model.Payment;
import dev.tsk.payments.port.PaymentStore;
import dev.tsk.payments.service.PaymentProviderRouter;
import dev.tsk.payments.spi.PaymentProvider;
import dev.tsk.payments.spi.ProviderOrderStatus;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;

import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Default {@link PaymentExpiryJob}, on its own single daemon thread. */
public class TskPaymentExpiryJob implements PaymentExpiryJob, SmartLifecycle {

    private static final Logger log = LoggerFactory.getLogger(TskPaymentExpiryJob.class);

    private final PaymentStore store;
    private final PaymentProviderRouter router;
    private final PaymentSettler settler;
    private final Duration interval;
    private final int batchSize;
    private final Clock clock;
    private ScheduledExecutorService executor;

    public TskPaymentExpiryJob(PaymentStore store, PaymentProviderRouter router, PaymentSettler settler, Duration interval,
                               int batchSize, Clock clock) {
        this.store = store;
        this.router = router;
        this.settler = settler;
        this.interval = interval;
        this.batchSize = Math.max(1, batchSize);
        this.clock = clock;
    }

    @Override
    public void runOnce() {
        for (Payment p : store.findExpired(clock.instant(), batchSize)) {
            try {
                close(p);
            } catch (RuntimeException e) {
                log.warn("[tsk-payments] could not close expired payment {}: {}", p.id(), e.toString());
            }
        }
        for (Payment p : store.findUngranted(batchSize)) {
            try {
                settler.grant(p);
            } catch (RuntimeException e) {
                log.warn("[tsk-payments] grant for payment {} failed again: {}", p.id(), e.toString());
            }
        }
    }

    private void close(Payment p) {
        PaymentProvider provider = router.provider(p.provider()).orElse(null);
        if (provider == null || p.providerOrderId() == null) {
            settler.expired(p, provider == null ? "expired_provider_disabled" : "expired");
            return;
        }
        if (settledFromGateway(provider, p)) return;
        provider.cancelOrder(p.providerOrderId(), p.flow());
        if (settledFromGateway(provider, p)) return;
        settler.expired(p, "expired");
    }

    /** A payment the gateway holds but whose webhook never came is settled from the gateway's own answer. */
    private boolean settledFromGateway(PaymentProvider provider, Payment p) {
        ProviderOrderStatus s = provider.fetchOrder(p.providerOrderId(), p.flow());
        if (s == null || !s.paid()) return false;
        settler.paid(p, s.providerPaymentId(), p.amount().sameAs(s.currency(), s.amountMinor()), s.paidAt());
        return true;
    }

    @Override
    public synchronized void start() {
        if (executor != null) return;
        executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "tsk-payments-expiry");
            t.setDaemon(true);
            return t;
        });
        long ms = Math.max(1000, interval.toMillis());
        executor.scheduleWithFixedDelay(this::safeRun, ms, ms, TimeUnit.MILLISECONDS);
    }

    private void safeRun() {
        try {
            runOnce();
        } catch (RuntimeException e) {
            log.warn("[tsk-payments] expiry job failed: {}", e.toString());
        }
    }

    @Override
    public synchronized void stop() {
        if (executor != null) executor.shutdownNow();
        executor = null;
    }

    @Override
    public synchronized boolean isRunning() {
        return executor != null;
    }
}
