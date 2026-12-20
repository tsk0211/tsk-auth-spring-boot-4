package dev.tsk.email.message;

import dev.tsk.email.support.EmailAddresses;

import java.util.regex.Pattern;

/** An image embedded in the HTML body and referenced as {@code <img src="cid:contentId">}. */
public record InlineImage(String contentId, String contentType, byte[] content) {

    private static final Pattern CID = Pattern.compile("[A-Za-z0-9._-]{1,100}");

    public InlineImage {
        if (contentId == null || !CID.matcher(contentId).matches()) throw new IllegalArgumentException("inline image contentId is not allowed");
        if (contentType == null || !contentType.toLowerCase(java.util.Locale.ROOT).startsWith("image/")) throw new IllegalArgumentException("inline image content type must be image/*");
        EmailAddresses.rejectLineBreaks("inline image content type", contentType);
        if (content == null || content.length == 0) throw new IllegalArgumentException("inline image content must not be empty");
        content = content.clone();
    }

    @Override
    public byte[] content() {
        return content.clone();
    }

    @Override
    public boolean equals(Object other) {
        return this == other || (other instanceof InlineImage o && java.util.Objects.equals(contentId, o.contentId) && java.util.Objects.equals(contentType, o.contentType) && java.util.Arrays.equals(content, o.content));
    }

    @Override
    public int hashCode() {
        return java.util.Objects.hash(contentId, contentType, java.util.Arrays.hashCode(content));
    }

    @Override
    public String toString() {
        return "InlineImage[" + contentId + ", " + content.length + " bytes]";
    }
}
