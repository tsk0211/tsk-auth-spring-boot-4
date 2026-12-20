package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.entity.JpaPaymentRecord;
import dev.tsk.auth.adapter.jpa.repository.JpaPaymentRepository;
import dev.tsk.payments.model.Money;
import dev.tsk.payments.model.Payment;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.model.PaymentMode;
import dev.tsk.payments.model.PaymentStatus;
import dev.tsk.payments.port.PaymentStore;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.data.domain.PageRequest;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;
import java.util.function.Consumer;
import java.util.stream.Collectors;

/**
 * Payments of tsk-payments in this database ({@code tsk.payments.store=jpa}). Every change re-reads the row and saves
 * it through the entity's version; when another instance changed it first, the change is checked again on the new row.
 */
public class JpaPaymentStore implements PaymentStore {

    private static final int ATTEMPTS = 3;
    private static final Set<String> OPEN = PaymentStatus.OPEN.stream().map(Enum::name).collect(Collectors.toUnmodifiableSet());

    private final JpaPaymentRepository repo;

    public JpaPaymentStore(JpaPaymentRepository repo) {
        this.repo = repo;
    }

    @Override
    public void insert(Payment p) {
        JpaPaymentRecord r = new JpaPaymentRecord();
        r.setId(p.id());
        r.setBuyerId(p.buyerId());
        r.setItemType(p.itemType());
        r.setItemId(p.itemId());
        r.setQuantity(p.quantity());
        r.setTitle(p.title());
        r.setCurrency(p.amount().currency());
        r.setAmountMinor(p.amount().amountMinor());
        r.setFlow(p.flow().name());
        r.setMethods(p.methods().stream().map(Enum::name).sorted().collect(Collectors.joining(",")));
        r.setProvider(p.provider());
        r.setMode(p.mode().name());
        r.setProviderOrderId(p.providerOrderId());
        r.setProviderPaymentId(p.providerPaymentId());
        r.setStatus(p.status().name());
        r.setCheckoutUrl(p.checkoutUrl());
        r.setQrImageUrl(p.qrImageUrl());
        r.setExpiresAt(p.expiresAt());
        r.setCreatedAt(p.createdAt());
        r.setUpdatedAt(p.updatedAt());
        r.setFailureReason(p.failureReason());
        r.setGranted(p.granted());
        r.setAttributes(encode(p.attributes()));
        repo.saveAndFlush(r);
    }

    @Override
    public boolean markPending(String id, String orderId, String checkoutUrl, String qrImageUrl, Instant expiresAt, Instant at) {
        return change(id, r -> PaymentStatus.CREATED.name().equals(r.getStatus()), r -> {
            r.setStatus(PaymentStatus.PENDING.name());
            r.setProviderOrderId(orderId);
            r.setCheckoutUrl(checkoutUrl);
            r.setQrImageUrl(qrImageUrl);
            r.setExpiresAt(expiresAt);
            r.setUpdatedAt(at);
        });
    }

    @Override
    public Optional<Payment> find(String id) {
        return repo.findById(id).map(JpaPaymentStore::toPayment);
    }

    @Override
    public Optional<Payment> findByProviderOrder(String provider, String providerOrderId) {
        return repo.findByProviderAndProviderOrderId(provider, providerOrderId).map(JpaPaymentStore::toPayment);
    }

    @Override
    public Optional<Payment> findByProviderPayment(String provider, String providerPaymentId) {
        return repo.findFirstByProviderAndProviderPaymentId(provider, providerPaymentId).map(JpaPaymentStore::toPayment);
    }

    @Override
    public boolean transition(String id, Set<PaymentStatus> from, PaymentStatus to, String providerPaymentId, String reason, Instant at) {
        Set<String> allowed = from.stream().map(Enum::name).collect(Collectors.toSet());
        return change(id, r -> allowed.contains(r.getStatus()), r -> {
            r.setStatus(to.name());
            if (providerPaymentId != null) r.setProviderPaymentId(providerPaymentId);
            if (reason != null) r.setFailureReason(clip(reason));
            r.setUpdatedAt(at);
        });
    }

    @Override
    public void noteFailure(String id, String reason, Instant at) {
        change(id, r -> OPEN.contains(r.getStatus()), r -> {
            r.setFailureReason(clip(reason));
            r.setUpdatedAt(at);
        });
    }

    @Override
    public void markGranted(String id, boolean granted, Instant at) {
        change(id, r -> r.isGranted() != granted, r -> {
            r.setGranted(granted);
            r.setUpdatedAt(at);
        });
    }

    @Override
    public List<Payment> forBuyer(String buyerId, int limit) {
        return repo.findByBuyerIdOrderByCreatedAtDesc(buyerId, PageRequest.of(0, limit)).stream().map(JpaPaymentStore::toPayment).toList();
    }

    @Override
    public int countOpen(String buyerId, Instant now) {
        return (int) repo.countOpen(buyerId, OPEN, now);
    }

    @Override
    public List<Payment> findExpired(Instant now, int limit) {
        return repo.findByStatusInAndExpiresAtLessThanEqualOrderByExpiresAtAsc(OPEN, now, PageRequest.of(0, limit)).stream()
                .map(JpaPaymentStore::toPayment).toList();
    }

    @Override
    public List<Payment> findUngranted(int limit) {
        return repo.findByStatusAndGrantedFalseOrderByUpdatedAtAsc(PaymentStatus.PAID.name(), PageRequest.of(0, limit)).stream()
                .map(JpaPaymentStore::toPayment).toList();
    }

    @Override
    public List<Payment> findByStatus(PaymentStatus status, int limit) {
        return repo.findByStatusOrderByUpdatedAtDesc(status.name(), PageRequest.of(0, limit)).stream()
                .map(JpaPaymentStore::toPayment).toList();
    }

    /** Applies {@code edit} when {@code when} holds on the current row; retries on the newer row after a version clash. */
    private boolean change(String id, Predicate<JpaPaymentRecord> when, Consumer<JpaPaymentRecord> edit) {
        for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
            JpaPaymentRecord row = repo.findById(id).orElse(null);
            if (row == null || !when.test(row)) return false;
            edit.accept(row);
            try {
                repo.saveAndFlush(row);
                return true;
            } catch (OptimisticLockingFailureException clash) {
                // another instance changed the row first; check again on the new row
            }
        }
        return false;
    }

    static Payment toPayment(JpaPaymentRecord r) {
        Set<PaymentMethod> methods = EnumSet.noneOf(PaymentMethod.class);
        if (r.getMethods() != null && !r.getMethods().isBlank()) {
            Arrays.stream(r.getMethods().split(",")).map(String::trim).map(PaymentMethod::valueOf).forEach(methods::add);
        }
        return new Payment(r.getId(), r.getBuyerId(), r.getItemType(), r.getItemId(), r.getQuantity(), r.getTitle(),
                new Money(r.getCurrency(), r.getAmountMinor()), PaymentFlow.valueOf(r.getFlow()), methods, r.getProvider(),
                PaymentMode.valueOf(r.getMode()), r.getProviderOrderId(), r.getProviderPaymentId(), PaymentStatus.valueOf(r.getStatus()),
                r.getCheckoutUrl(), r.getQrImageUrl(), r.getExpiresAt(), r.getCreatedAt(), r.getUpdatedAt(), r.getFailureReason(),
                r.isGranted(), decode(r.getAttributes()));
    }

    /** Attributes as {@code key=value&key=value}, each part URL-encoded. */
    static String encode(Map<String, String> attributes) {
        if (attributes == null || attributes.isEmpty()) return null;
        return attributes.entrySet().stream().map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                + URLEncoder.encode(e.getValue() == null ? "" : e.getValue(), StandardCharsets.UTF_8)).collect(Collectors.joining("&"));
    }

    static Map<String, String> decode(String text) {
        Map<String, String> out = new LinkedHashMap<>();
        if (text == null || text.isBlank()) return out;
        for (String pair : text.split("&")) {
            String[] kv = pair.split("=", 2);
            out.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8), kv.length > 1 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : "");
        }
        return out;
    }

    private static String clip(String value) {
        return value == null || value.length() <= 200 ? value : value.substring(0, 200);
    }
}
