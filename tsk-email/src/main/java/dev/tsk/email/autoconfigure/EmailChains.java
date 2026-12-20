package dev.tsk.email.autoconfigure;

import dev.tsk.email.sender.EmailSender;
import dev.tsk.email.sender.FailoverEmailSender;
import dev.tsk.email.sender.SmtpEmailSender;
import dev.tsk.email.message.EmailMessage;
import org.springframework.mail.javamail.JavaMailSenderImpl;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Properties;

/** Builds the links of {@code tsk.email.provider=chain} from {@code tsk.email.chain} and {@code tsk.email.accounts.*}. */
final class EmailChains {

    private EmailChains() {}

    /** @throws IllegalStateException with a message naming what to set, for any misconfiguration. */
    static List<FailoverEmailSender.Link> links(TskEmailProperties props) {
        List<FailoverEmailSender.Link> links = new ArrayList<>();
        String chain = props.getChain() == null ? "" : props.getChain();
        for (String raw : chain.split(",")) {
            String entry = raw.trim();
            if (entry.isEmpty()) continue;
            String[] parts = entry.split(":", 2);
            String name = parts[0].trim().toLowerCase(Locale.ROOT);
            int limit = 0;
            if (parts.length == 2) {
                try {
                    limit = Integer.parseInt(parts[1].trim());
                } catch (NumberFormatException e) {
                    throw new IllegalStateException("tsk.email.chain entry '" + entry + "': the limit after ':' must be a whole number.");
                }
                if (limit <= 0) {
                    throw new IllegalStateException("tsk.email.chain entry '" + entry + "': the daily limit must be positive (omit it for unlimited).");
                }
            }
            TskEmailProperties.Account a = props.getAccounts().get(name);
            if (a == null) {
                throw new IllegalStateException("tsk.email.chain names '" + name + "' but tsk.email.accounts." + name
                        + " is not configured (needs host, from-address and, normally, username and password).");
            }
            if (a.getHost() == null || a.getHost().isBlank()) {
                throw new IllegalStateException("tsk.email.accounts." + name + ".host is not set.");
            }
            JavaMailSenderImpl mail = new JavaMailSenderImpl();
            mail.setHost(a.getHost());
            mail.setPort(a.getPort());
            if (a.isAuth()) {
                mail.setUsername(a.getUsername());
                mail.setPassword(a.getPassword());
            }
            Properties p = mail.getJavaMailProperties();
            p.put("mail.smtp.auth", String.valueOf(a.isAuth()));
            p.put("mail.smtp.starttls.enable", "true");
            String fromName = a.getFromName() == null || a.getFromName().isBlank() ? props.getFromName() : a.getFromName();
            links.add(new FailoverEmailSender.Link(new Named(name, new SmtpEmailSender(mail, a.getFromAddress(), fromName)), limit));
        }
        if (links.isEmpty()) throw new IllegalStateException("tsk.email.provider=chain needs tsk.email.chain, e.g. smtp:450,ses.");
        return links;
    }

    /** Reports the chain entry's name (smtp, ses) in logs instead of the generic "smtp". */
    private record Named(String name, EmailSender delegate) implements EmailSender {
        @Override public void send(EmailMessage message) { delegate.send(message); }
    }
}
