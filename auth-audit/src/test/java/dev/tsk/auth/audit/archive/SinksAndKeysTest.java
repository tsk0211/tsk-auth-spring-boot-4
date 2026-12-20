package dev.tsk.auth.audit.archive;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.ChecksumAlgorithm;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.ObjectLockMode;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;
import software.amazon.awssdk.services.s3.model.S3Exception;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Where archives are kept, and how the signing and encryption keys are read. */
class SinksAndKeysTest {

    @TempDir
    Path dir;

    // ── directory ───────────────────────────────────────────────────────────────

    @Test
    void theDirectorySinkStoresConfirmsAndKeepsTheFileReadOnly() throws IOException {
        Path source = dir.resolve("source.tska");
        Files.writeString(source, "archive bytes");
        DirectorySink sink = new DirectorySink(dir.resolve("a/b/archive"));

        String location = sink.store(source, "audit-2023-01.tska");

        assertThat(Path.of(location)).hasContent("archive bytes");
        assertThat(sink.exists("audit-2023-01.tska", Files.size(source))).isTrue();
        assertThat(sink.exists("audit-2023-01.tska", 3)).as("a file of another size is not the archive").isFalse();
        assertThat(sink.exists("audit-2099-01.tska", 1)).isFalse();
        assertThat(isReadOnly(Path.of(location))).as("read-only once stored").isTrue();
        assertThat(Path.of(location).getParent()).isDirectoryContaining(p -> p.getFileName().toString().equals("audit-2023-01.tska"))
                .isDirectoryNotContaining(p -> p.getFileName().toString().endsWith(".partial"));
    }

    /**
     * Read from the file's permission bits, not Files.isWritable: that asks whether this process may write, and root
     * (a CI container, a Docker build) may write any file whatever its bits, which made this test fail only as root.
     */
    private static boolean isReadOnly(Path file) throws IOException {
        if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            var perms = Files.getPosixFilePermissions(file);
            return !perms.contains(java.nio.file.attribute.PosixFilePermission.OWNER_WRITE)
                    && !perms.contains(java.nio.file.attribute.PosixFilePermission.GROUP_WRITE)
                    && !perms.contains(java.nio.file.attribute.PosixFilePermission.OTHERS_WRITE);
        }
        return !Files.isWritable(file);
    }

    @Test
    void anUnfinishedEarlierAttemptIsReplaced() throws IOException {
        Path first = dir.resolve("first");
        Files.writeString(first, "old attempt");
        Path second = dir.resolve("second");
        Files.writeString(second, "the real archive");
        DirectorySink sink = new DirectorySink(dir.resolve("archive"));
        sink.store(first, "audit-2023-01.tska");

        String location = sink.store(second, "audit-2023-01.tska");

        assertThat(Path.of(location)).hasContent("the real archive");
    }

    @Test
    void aNameThatEscapesTheFolderIsRefused() throws IOException {
        Path source = dir.resolve("s");
        Files.writeString(source, "x");
        DirectorySink sink = new DirectorySink(dir.resolve("archive"));

        assertThatThrownBy(() -> sink.store(source, "../evil.tska")).isInstanceOf(ArchiveException.class);
        assertThatThrownBy(() -> sink.store(source, "a/b.tska")).isInstanceOf(ArchiveException.class);
    }

    // ── S3 ──────────────────────────────────────────────────────────────────────

    @Test
    void s3GetsTheFileWithAChecksumAndIsAskedBackForItsSize() throws IOException {
        Path source = dir.resolve("s");
        Files.writeString(source, "twelve bytes");
        S3Client s3 = mock(S3Client.class);
        when(s3.putObject(any(PutObjectRequest.class), any(RequestBody.class))).thenReturn(PutObjectResponse.builder().build());
        when(s3.headObject(any(HeadObjectRequest.class))).thenReturn(HeadObjectResponse.builder().contentLength(12L).build());
        S3Sink sink = new S3Sink(s3, "audit-bucket", "audit/", 0, "DEEP_ARCHIVE");

        String location = sink.store(source, "audit-2023-01.tska");

        assertThat(location).isEqualTo("s3://audit-bucket/audit/audit-2023-01.tska");
        ArgumentCaptor<PutObjectRequest> put = ArgumentCaptor.forClass(PutObjectRequest.class);
        verify(s3).putObject(put.capture(), any(RequestBody.class));
        assertThat(put.getValue().bucket()).isEqualTo("audit-bucket");
        assertThat(put.getValue().key()).isEqualTo("audit/audit-2023-01.tska");
        assertThat(put.getValue().checksumAlgorithm()).isEqualTo(ChecksumAlgorithm.SHA256);
        assertThat(put.getValue().storageClassAsString()).isEqualTo("DEEP_ARCHIVE");
        assertThat(put.getValue().objectLockMode()).as("no lock unless asked").isNull();
    }

    @Test
    void s3ObjectLockInComplianceModeIsUsedWhenAsked() throws IOException {
        Path source = dir.resolve("s");
        Files.writeString(source, "twelve bytes");
        S3Client s3 = mock(S3Client.class);
        when(s3.putObject(any(PutObjectRequest.class), any(RequestBody.class))).thenReturn(PutObjectResponse.builder().build());
        when(s3.headObject(any(HeadObjectRequest.class))).thenReturn(HeadObjectResponse.builder().contentLength(12L).build());

        new S3Sink(s3, "b", "", 3650, null).store(source, "audit-2023-01.tska");

        ArgumentCaptor<PutObjectRequest> put = ArgumentCaptor.forClass(PutObjectRequest.class);
        verify(s3).putObject(put.capture(), any(RequestBody.class));
        assertThat(put.getValue().objectLockMode()).isEqualTo(ObjectLockMode.COMPLIANCE);
        assertThat(put.getValue().objectLockRetainUntilDate()).isAfter(java.time.Instant.now().plus(3600, java.time.temporal.ChronoUnit.DAYS));
    }

    @Test
    void s3ThatDoesNotShowTheObjectAtTheRightSizeIsAFailure() throws IOException {
        Path source = dir.resolve("s");
        Files.writeString(source, "twelve bytes");
        S3Client s3 = mock(S3Client.class);
        when(s3.putObject(any(PutObjectRequest.class), any(RequestBody.class))).thenReturn(PutObjectResponse.builder().build());
        when(s3.headObject(any(HeadObjectRequest.class))).thenReturn(HeadObjectResponse.builder().contentLength(5L).build());

        assertThatThrownBy(() -> new S3Sink(s3, "b", "", 0, null).store(source, "x.tska"))
                .isInstanceOf(ArchiveException.class).hasMessageContaining("size");
    }

    @Test
    void s3ErrorsAndMissingObjectsAreHandled() throws IOException {
        Path source = dir.resolve("s");
        Files.writeString(source, "x");
        S3Client s3 = mock(S3Client.class);
        when(s3.putObject(any(PutObjectRequest.class), any(RequestBody.class))).thenThrow(S3Exception.builder().message("AccessDenied").build());
        assertThatThrownBy(() -> new S3Sink(s3, "b", "", 0, null).store(source, "x.tska"))
                .isInstanceOf(ArchiveException.class).hasMessageContaining("AccessDenied");

        S3Client missing = mock(S3Client.class);
        when(missing.headObject(any(HeadObjectRequest.class))).thenThrow(NoSuchKeyException.builder().message("nope").build());
        assertThat(new S3Sink(missing, "b", "", 0, null).exists("x.tska", 1)).isFalse();
    }

    // ── keys ────────────────────────────────────────────────────────────────────

    private static String pem(String label, byte[] der) {
        return "-----BEGIN " + label + "-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der) + "\n-----END " + label + "-----\n";
    }

    @Test
    void keysAreReadFromPemTextAndFromFiles() throws Exception {
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(256);
        KeyPair pair = ec.generateKeyPair();
        String publicPem = pem("PUBLIC KEY", pair.getPublic().getEncoded());
        String privatePem = pem("PRIVATE KEY", pair.getPrivate().getEncoded());
        Path file = dir.resolve("private.pem");
        Files.writeString(file, privatePem);

        assertThat(PemKeys.publicKey(publicPem)).isEqualTo(pair.getPublic());
        assertThat(PemKeys.privateKey(PemKeys.read("file:" + file))).isEqualTo(pair.getPrivate());
        assertThat(PemKeys.privateKey(PemKeys.read(file.toString()))).isEqualTo(pair.getPrivate());
        assertThat(PemKeys.read(publicPem)).isEqualTo(publicPem.trim());
        assertThat(PemKeys.fingerprint(pair.getPublic())).hasSize(16).isEqualTo(PemKeys.fingerprint(pair.getPublic()));
    }

    @Test
    void badKeyMaterialIsAClearError() {
        assertThatThrownBy(() -> PemKeys.publicKey("not a key")).isInstanceOf(ArchiveException.class);
        assertThatThrownBy(() -> PemKeys.privateKey("-----BEGIN PRIVATE KEY-----\n!!!\n-----END PRIVATE KEY-----"))
                .isInstanceOf(ArchiveException.class);
        assertThatThrownBy(() -> PemKeys.read(null)).isInstanceOf(ArchiveException.class);
        assertThatThrownBy(() -> PemKeys.read("file:/does/not/exist.pem")).isInstanceOf(ArchiveException.class).hasMessageContaining("exist.pem");
    }

    @Test
    void aKeyFetchedFromASecretManagerSignsAndVerifies() throws Exception {
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(256);
        KeyPair pair = ec.generateKeyPair();
        AwsSecretSigner signer = new AwsSecretSigner(() -> pem("PRIVATE KEY", pair.getPrivate().getEncoded()), "aws-secret:audit-signing:1");

        byte[] signature = signer.sign("manifest".getBytes());

        assertThat(signer.keyId()).isEqualTo("aws-secret:audit-signing:1");
        assertThat(signer.algorithm()).isEqualTo("SHA256withECDSA");
        Signature verify = Signature.getInstance("SHA256withECDSA");
        verify.initVerify(pair.getPublic());
        verify.update("manifest".getBytes());
        assertThat(verify.verify(signature)).isTrue();
    }

    @Test
    void anEmptyOrUnreadableSecretIsAnErrorNotAnUnsignedArchive() {
        assertThatThrownBy(() -> new AwsSecretSigner(() -> " ", "k").sign(new byte[] {1})).isInstanceOf(ArchiveException.class);
        assertThatThrownBy(() -> new AwsSecretSigner(() -> { throw new ArchiveException("denied"); }, "k").sign(new byte[] {1}))
                .isInstanceOf(ArchiveException.class).hasMessageContaining("denied");
    }
}
