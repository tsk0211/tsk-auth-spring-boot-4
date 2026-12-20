package dev.tsk.email.message;

/** A file attached to a message. The file name is checked so it cannot carry a path or a header break. */
public record Attachment(String filename, String contentType, byte[] content) {

    public Attachment {
        if (filename == null || filename.isBlank()) throw new IllegalArgumentException("attachment filename must not be blank");
        if (filename.length() > 200 || filename.contains("/") || filename.contains("\\") || filename.contains("..")) {
            throw new IllegalArgumentException("attachment filename is not allowed");
        }
        dev.tsk.email.support.EmailAddresses.rejectLineBreaks("attachment filename", filename);
        if (contentType == null || contentType.isBlank()) contentType = "application/octet-stream";
        dev.tsk.email.support.EmailAddresses.rejectLineBreaks("attachment content type", contentType);
        if (content == null || content.length == 0) throw new IllegalArgumentException("attachment content must not be empty");
        content = content.clone();
    }

    @Override
    public byte[] content() {
        return content.clone();
    }

    @Override
    public boolean equals(Object other) {
        return this == other || (other instanceof Attachment o && java.util.Objects.equals(filename, o.filename) && java.util.Objects.equals(contentType, o.contentType) && java.util.Arrays.equals(content, o.content));
    }

    @Override
    public int hashCode() {
        return java.util.Objects.hash(filename, contentType, java.util.Arrays.hashCode(content));
    }

    @Override
    public String toString() {
        return "Attachment[" + filename + ", " + content.length + " bytes]";
    }
}
