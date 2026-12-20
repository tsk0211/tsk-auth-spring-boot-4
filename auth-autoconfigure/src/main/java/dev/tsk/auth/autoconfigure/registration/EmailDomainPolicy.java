package dev.tsk.auth.autoconfigure.registration;

import java.util.List;
import java.util.Locale;

/**
 * Rejects placeholder email addresses at sign-up (alice@example.com, bob@localhost, carol@x.test).
 *
 * <p>Blocks the domains RFC 2606 / RFC 6761 reserve for documentation and testing: {@code example.com},
 * {@code example.org}, {@code example.net} (and any subdomain), the TLDs {@code .example .test .invalid
 * .localhost}, and {@code localhost}. Developers who need them (local testing, demos) switch the check off with
 * {@code tsk.auth.registration.allow-reserved-email-domains=true}.
 *
 * <p>This only stops placeholders and typos. It cannot tell a made-up address on a real domain from a real one;
 * only email verification ({@code tsk.auth.security.require-verified-email}) does that.
 */
public final class EmailDomainPolicy implements dev.tsk.auth.core.port.EmailAddressPolicy {

    private static final List<String> RESERVED_DOMAINS = List.of("example.com", "example.org", "example.net", "localhost");
    private static final List<String> RESERVED_TLDS = List.of("example", "test", "invalid", "localhost");

    private final boolean allowReserved;

    public EmailDomainPolicy(boolean allowReserved) { this.allowReserved = allowReserved; }

    public static EmailDomainPolicy allowAll() { return new EmailDomainPolicy(true); }

    /** True when the address may register. Expects an address already known to contain an '@'. */
    @Override
    public boolean permits(String email) {
        if (allowReserved || email == null) return true;
        int at = email.lastIndexOf('@');
        if (at < 0) return true;
        String domain = email.substring(at + 1).trim().toLowerCase(Locale.ROOT);
        if (domain.endsWith(".")) domain = domain.substring(0, domain.length() - 1);
        for (String d : RESERVED_DOMAINS) {
            if (domain.equals(d) || domain.endsWith("." + d)) return false;
        }
        String tld = domain.substring(domain.lastIndexOf('.') + 1);
        return !RESERVED_TLDS.contains(tld);
    }
}
