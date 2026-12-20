package dev.tsk.auth.audit.archive;

/** Something went wrong making, storing or checking an audit archive. The message says what, and is safe to log. */
public class ArchiveException extends RuntimeException {

    public ArchiveException(String message) {
        super(message);
    }

    public ArchiveException(String message, Throwable cause) {
        super(message, cause);
    }
}
