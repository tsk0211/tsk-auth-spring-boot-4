package dev.tsk.auth.audit.archive;

import java.nio.file.Path;

/**
 * Where a finished archive file is kept. The archive is already encrypted and signed, so a sink only has to keep the bytes and
 * confirm it did. Add your own (Azure Blob, GCS, an SFTP server) by providing a bean of this type.
 */
public interface AuditArchiveSink {

    /** {@code directory}, {@code s3} ... for the logs. */
    String kind();

    /**
     * Stores {@code file} under {@code name}, replacing a leftover of an earlier, unfinished attempt, and confirms that it is there
     * in full (the size matches) before returning.
     *
     * @return where it is now, for the register: a path or a URL
     */
    String store(Path file, String name);

    /** Whether something of exactly this size is stored under the name. */
    boolean exists(String name, long size);
}
