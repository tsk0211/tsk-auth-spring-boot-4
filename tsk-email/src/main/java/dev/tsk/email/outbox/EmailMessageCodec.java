package dev.tsk.email.outbox;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.email.message.Attachment;
import dev.tsk.email.message.EmailMessage;
import dev.tsk.email.message.InlineImage;

import java.util.List;
import java.util.Map;

/**
 * Turns an {@link EmailMessage} into JSON for a store and back. Decoding goes through the message builder, so a
 * stored payload is validated again (addresses, header breaks, sizes) before it is sent. Uses its own mapper so an
 * application's Jackson settings cannot change the stored format.
 */
public final class EmailMessageCodec {

    /** Bumped if the stored shape ever changes incompatibly. */
    static final int VERSION = 1;

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private EmailMessageCodec() {}

    record Stored(int v, List<String> to, List<String> cc, List<String> bcc, String type, String from, String fromName,
                  String replyTo, String subject, String html, String text, Map<String, String> headers,
                  List<StoredFile> attachments, List<StoredFile> inlineImages) {}

    record StoredFile(String name, String contentType, byte[] content) {
        @Override
        public boolean equals(Object o) {
            return o instanceof StoredFile f && java.util.Objects.equals(name, f.name)
                    && java.util.Objects.equals(contentType, f.contentType) && java.util.Arrays.equals(content, f.content);
        }

        @Override
        public int hashCode() {
            return 31 * java.util.Objects.hash(name, contentType) + java.util.Arrays.hashCode(content);
        }

        @Override
        public String toString() {
            return "StoredFile[name=" + name + ", contentType=" + contentType + ", bytes=" + (content == null ? 0 : content.length) + "]";
        }
    }

    public static String encode(EmailMessage m) {
        Stored s = new Stored(VERSION, m.to(), m.cc(), m.bcc(), m.type(), m.from(), m.fromName(), m.replyTo(),
                m.subject(), m.html(), m.text(), m.headers(),
                m.attachments().stream().map(a -> new StoredFile(a.filename(), a.contentType(), a.content())).toList(),
                m.inlineImages().stream().map(i -> new StoredFile(i.contentId(), i.contentType(), i.content())).toList());
        try {
            return MAPPER.writeValueAsString(s);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("could not encode an email message: " + e.getClass().getSimpleName());
        }
    }

    /** @throws IllegalArgumentException when the payload is unreadable or no longer a valid message. */
    public static EmailMessage decode(String json) {
        Stored s;
        try {
            s = MAPPER.readValue(json, Stored.class);
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("stored email payload is unreadable: " + e.getClass().getSimpleName());
        }
        if (s.v() != VERSION) throw new IllegalArgumentException("stored email payload has unknown version " + s.v());
        EmailMessage.Builder b = EmailMessage.builder().type(s.type()).from(s.from(), s.fromName()).replyTo(s.replyTo())
                .subject(s.subject()).html(s.html()).text(s.text());
        nn(s.to()).forEach(b::to);
        nn(s.cc()).forEach(b::cc);
        nn(s.bcc()).forEach(b::bcc);
        if (s.headers() != null) s.headers().forEach(b::header);
        nn(s.attachments()).forEach(f -> b.attachment(new Attachment(f.name(), f.contentType(), f.content())));
        nn(s.inlineImages()).forEach(f -> b.inlineImage(new InlineImage(f.name(), f.contentType(), f.content())));
        return b.build();
    }

    private static <T> List<T> nn(List<T> l) {
        return l == null ? List.of() : l;
    }
}
