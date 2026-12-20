package dev.tsk.payments.model;

import java.util.Map;

/**
 * Something a buyer can pay for, as your {@link dev.tsk.payments.api.TskPayableResolver} prices it on the server: a plan,
 * a credit pack, a top-up or any one-time item. {@code unitPrice} times the quantity is what the buyer pays; the browser
 * never sends an amount. {@code maxQuantity} caps a quantity (1 for most items). {@code attributes} are details your
 * {@link dev.tsk.payments.api.TskPaymentListener} needs back when it grants the item.
 */
public record Payable(String itemType, String itemId, String title, Money unitPrice, int maxQuantity,
                      Map<String, String> attributes) {

    public Payable {
        if (itemType == null || itemType.isBlank()) throw new IllegalArgumentException("itemType is required");
        if (itemId == null || itemId.isBlank()) throw new IllegalArgumentException("itemId is required");
        if (unitPrice == null) throw new IllegalArgumentException("unitPrice is required");
        if (maxQuantity < 1) maxQuantity = 1;
        attributes = attributes == null ? Map.of() : Map.copyOf(attributes);
    }

    public static Payable of(String itemType, String itemId, String title, Money price) {
        return new Payable(itemType, itemId, title, price, 1, Map.of());
    }

    /** The total for {@code quantity}; throws when the quantity is out of range or the total would overflow. */
    public Money total(int quantity) {
        if (quantity < 1 || quantity > maxQuantity) throw new IllegalArgumentException("quantity_out_of_range");
        return new Money(unitPrice.currency(), Math.multiplyExact(unitPrice.amountMinor(), quantity));
    }
}
