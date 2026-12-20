package dev.tsk.auth.audit.archive;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;

/** Keeps archives in a folder. Written beside the final name and moved into place, so a crash never leaves a half file under the real name. */
public final class DirectorySink implements AuditArchiveSink {

    private final Path directory;

    public DirectorySink(Path directory) {
        this.directory = directory.toAbsolutePath().normalize();
        try {
            Files.createDirectories(this.directory);
        } catch (IOException e) {
            throw new ArchiveException("Cannot create the archive folder " + this.directory + ": " + e.getMessage(), e);
        }
    }

    @Override public String kind() { return "directory"; }

    @Override
    public String store(Path file, String name) {
        Path target = resolve(name);
        Path partial = directory.resolve(name + ".partial");
        try {
            Files.copy(file, partial, StandardCopyOption.REPLACE_EXISTING);
            if (Files.size(partial) != Files.size(file)) throw new ArchiveException("The copy of " + name + " is not the size of the original");
            try {
                Files.move(partial, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (java.nio.file.AtomicMoveNotSupportedException e) {
                Files.move(partial, target, StandardCopyOption.REPLACE_EXISTING);
            }
            try {
                Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("r--r-----"));
            } catch (UnsupportedOperationException | IOException ignored) {
                // not a POSIX file system: the folder's own protection is all there is
            }
            return target.toString();
        } catch (IOException e) {
            throw new ArchiveException("Could not store " + name + " in " + directory + ": " + e.getMessage(), e);
        }
    }

    @Override
    public boolean exists(String name, long size) {
        try {
            Path target = resolve(name);
            return Files.isRegularFile(target) && Files.size(target) == size;
        } catch (IOException e) {
            return false;
        }
    }

    private Path resolve(String name) {
        if (name.contains("/") || name.contains("\\") || name.contains("..")) throw new ArchiveException("Not a file name: " + name);
        return directory.resolve(name);
    }
}
