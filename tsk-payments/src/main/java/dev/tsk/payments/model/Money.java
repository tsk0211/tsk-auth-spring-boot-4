package dev.tsk.payments.model;

import java.util.Locale;

/** An amount in a currency's minor unit (paise, cents). Never a floating point number. */
public record Money(String currency, long amountMinor) {

    public Money {
        if (currency == null || !currency.matches("[A-Za-z]{3}")) throw new IllegalArgumentException("currency must be an ISO 4217 code");
        if (amountMinor <= 0) throw new IllegalArgumentException("amount must be positive");
        currency = currency.toUpperCase(Locale.ROOT);
    }

    public boolean sameAs(String otherCurrency, long otherAmountMinor) {
        return currency.equalsIgnoreCase(otherCurrency) && amountMinor == otherAmountMinor;
    }
}
