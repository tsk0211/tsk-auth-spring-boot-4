package dev.tsk.email.message;

import dev.tsk.email.support.EmailAddresses;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * One outgoing message. Everything is validated at construction, so a message that exists is safe to
 * hand to any transport: addresses are valid, no header value carries a line break, and the headers a
 * caller must not override (From, To, Subject, ...) are rejected.
 *
 * <pre>
 * EmailMessage.builder().to("a@b.com").subject("Hi").html("&lt;p&gt;Hi&lt;/p&gt;").text("Hi")
 *         .header("List-Unsubscribe", "&lt;https://app.example.com/u/abc&gt;").build();
 * </pre>
 *
 * {@code type} says what the mail is for (a template key such as {@code VERIFY_EMAIL}). {@code from} and
 * {@code fromName} override the transport's configured sender; they are normally filled in from
 * {@code tsk.email.identities} by {@code SenderIdentityEmailSender}, not by the code asking for the mail.
 */
public final class EmailMessage {

    public static final int MAX_RECIPIENTS = 50;
    public static final int MAX_ATTACHMENT_BYTES_TOTAL = 10 * 1024 * 1024;

    private static final Pattern TYPE_PATTERN = Pattern.compile("[A-Za-z0-9_.-]{1,80}");
    private static final Pattern HEADER_NAME = Pattern.compile("[A-Za-z0-9-]{1,60}");
    private static final Set<String> RESERVED_HEADERS = Set.of(
            "from", "to", "cc", "bcc", "reply-to", "subject", "date", "message-id", "sender",
            "return-path", "mime-version", "content-type", "content-transfer-encoding", "content-disposition");

    private final List<String> to;
    private final List<String> cc;
    private final List<String> bcc;
    private final String type;
    private final String from;
    private final String fromName;
    private final String replyTo;
    private final String subject;
    private final String html;
    private final String text;
    private final Map<String, String> headers;
    private final List<Attachment> attachments;
    private final List<InlineImage> inlineImages;

    private EmailMessage(Builder b) {
        this.to = validateAll(b.to);
        this.cc = validateAll(b.cc);
        this.bcc = validateAll(b.bcc);
        if (to.isEmpty()) throw new IllegalArgumentException("a message needs at least one recipient");
        if (to.size() + cc.size() + bcc.size() > MAX_RECIPIENTS) throw new IllegalArgumentException("too many recipients");
        if (b.type != null && !TYPE_PATTERN.matcher(b.type).matches()) throw new IllegalArgumentException("type is not allowed");
        this.type = b.type;
        this.from = b.from == null ? null : EmailAddresses.requireValid(b.from);
        if (b.fromName != null) EmailAddresses.rejectLineBreaks("from-name", b.fromName);
        this.fromName = blankToNull(b.fromName);
        this.replyTo = b.replyTo == null ? null : EmailAddresses.requireValid(b.replyTo);
        if (b.subject == null || b.subject.isBlank()) throw new IllegalArgumentException("subject must not be blank");
        EmailAddresses.rejectLineBreaks("subject", b.subject);
        this.subject = b.subject;
        if ((b.html == null || b.html.isBlank()) && (b.text == null || b.text.isBlank())) {
            throw new IllegalArgumentException("a message needs an HTML or text body");
        }
        this.html = blankToNull(b.html);
        this.text = blankToNull(b.text);
        Map<String, String> h = new LinkedHashMap<>();
        b.headers.forEach((name, value) -> {
            if (name == null || !HEADER_NAME.matcher(name).matches()) throw new IllegalArgumentException("header name is not allowed");
            if (RESERVED_HEADERS.contains(name.toLowerCase(Locale.ROOT))) throw new IllegalArgumentException("header '" + name + "' cannot be set directly");
            if (value == null) throw new IllegalArgumentException("header value must not be null");
            EmailAddresses.rejectLineBreaks("header value", value);
            h.put(name, value);
        });
        this.headers = Collections.unmodifiableMap(h);
        long total = b.attachments.stream().mapToLong(a -> a.content().length).sum()
                + b.inlineImages.stream().mapToLong(i -> i.content().length).sum();
        if (total > MAX_ATTACHMENT_BYTES_TOTAL) throw new IllegalArgumentException("attachments are too large");
        this.attachments = List.copyOf(b.attachments);
        this.inlineImages = List.copyOf(b.inlineImages);
    }

    private static List<String> validateAll(List<String> raw) {
        List<String> out = new ArrayList<>();
        for (String a : raw) out.add(EmailAddresses.requireValid(a));
        return Collections.unmodifiableList(out);
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }

    /** Shortcut for the common single-recipient case. */
    public static EmailMessage of(String to, String subject, String html, String text) {
        return builder().to(to).subject(subject).html(html).text(text).build();
    }

    public static Builder builder() {
        return new Builder();
    }

    public List<String> to() { return to; }
    public List<String> cc() { return cc; }
    public List<String> bcc() { return bcc; }
    /** What the mail is for, or null. */
    public String type() { return type; }
    /** Sender address overriding the transport's own, or null. */
    public String from() { return from; }
    /** Sender display name overriding the transport's own, or null. */
    public String fromName() { return fromName; }
    public String replyTo() { return replyTo; }
    public String subject() { return subject; }
    public String html() { return html; }
    public String text() { return text; }
    public Map<String, String> headers() { return headers; }
    public List<Attachment> attachments() { return attachments; }
    public List<InlineImage> inlineImages() { return inlineImages; }

    /** A builder holding everything this message holds, to derive a changed copy. */
    public Builder toBuilder() {
        Builder b = new Builder().type(type).from(from, fromName).replyTo(replyTo).subject(subject).html(html).text(text);
        b.to.addAll(to);
        b.cc.addAll(cc);
        b.bcc.addAll(bcc);
        b.headers.putAll(headers);
        b.attachments.addAll(attachments);
        b.inlineImages.addAll(inlineImages);
        return b;
    }

    /** The first "to" address — what logs and failure reports refer to. */
    public String primaryRecipient() {
        return to.get(0);
    }

    /** Never prints the body, headers or attachments: they can contain links and codes. */
    @Override
    public String toString() {
        return "EmailMessage[to=" + EmailAddresses.mask(primaryRecipient())
                + (to.size() > 1 ? " (+" + (to.size() - 1) + ")" : "") + ", subject=" + subject + "]";
    }

    public static final class Builder {
        private final List<String> to = new ArrayList<>();
        private final List<String> cc = new ArrayList<>();
        private final List<String> bcc = new ArrayList<>();
        private String type;
        private String from;
        private String fromName;
        private String replyTo;
        private String subject;
        private String html;
        private String text;
        private final Map<String, String> headers = new LinkedHashMap<>();
        private final List<Attachment> attachments = new ArrayList<>();
        private final List<InlineImage> inlineImages = new ArrayList<>();

        public Builder to(String address) { to.add(address); return this; }
        public Builder cc(String address) { cc.add(address); return this; }
        public Builder bcc(String address) { bcc.add(address); return this; }
        public Builder type(String type) { this.type = type; return this; }
        public Builder from(String address, String name) { this.from = address; this.fromName = name; return this; }
        public Builder replyTo(String address) { this.replyTo = address; return this; }
        public Builder subject(String subject) { this.subject = subject; return this; }
        public Builder html(String html) { this.html = html; return this; }
        public Builder text(String text) { this.text = text; return this; }
        public Builder header(String name, String value) { headers.put(name, value); return this; }
        public Builder attachment(Attachment attachment) { attachments.add(attachment); return this; }
        public Builder inlineImage(InlineImage image) { inlineImages.add(image); return this; }

        public EmailMessage build() {
            return new EmailMessage(this);
        }
    }
}
