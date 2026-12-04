package com.securefile;

import com.securefile.audit.AuditEvent;
import com.securefile.audit.AuditRepository;
import com.securefile.crypto.AesGcmStrategy;
import com.securefile.io.FileIntegrityChecker;
import com.securefile.model.CryptoRequest;
import com.securefile.model.OperationResult;
import com.securefile.security.AccessValidator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AccessValidatorAndStreamTest {

    @TempDir
    Path tempDir;

    @Test
    void rejectsMissingAndEmptyInputFiles() throws Exception {
        AccessValidator validator = new AccessValidator();
        Path missing = tempDir.resolve("does-not-exist.txt");
        Path output = tempDir.resolve("out.enc");

        CryptoRequest missingReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.ENCRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(missing)
                .outputPath(output)
                .passphrase("valid-pass".toCharArray())
                .build();

        assertThrows(AccessValidator.ValidationException.class, () -> validator.validateAll(missingReq));
        missingReq.wipeSecrets();

        Path empty = tempDir.resolve("empty.txt");
        Files.createFile(empty);
        CryptoRequest emptyReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.ENCRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(empty)
                .outputPath(output)
                .passphrase("valid-pass".toCharArray())
                .build();

        assertThrows(AccessValidator.ValidationException.class, () -> validator.validateAll(emptyReq));
        emptyReq.wipeSecrets();
    }

    @Test
    void preventsSilentOverwriteUnlessEnabled() throws Exception {
        AccessValidator validator = new AccessValidator();
        Path input = tempDir.resolve("in.txt");
        Path output = tempDir.resolve("existing.enc");
        Files.writeString(input, "hello");
        Files.writeString(output, "already here");

        CryptoRequest noOverwrite = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.ENCRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(input)
                .outputPath(output)
                .passphrase("valid-pass".toCharArray())
                .overwrite(false)
                .build();
        assertThrows(AccessValidator.ValidationException.class, () -> validator.validateAll(noOverwrite));
        noOverwrite.wipeSecrets();

        CryptoRequest withOverwrite = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.ENCRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(input)
                .outputPath(output)
                .passphrase("valid-pass".toCharArray())
                .overwrite(true)
                .build();
        validator.validateAll(withOverwrite);
        withOverwrite.wipeSecrets();
    }

    @Test
    void locksAfterMaxFailedAttemptsAndUnlocksCleanly() throws Exception {
        AccessValidator validator = new AccessValidator(3);
        Path input = tempDir.resolve("in.txt");
        Path output = tempDir.resolve("out.enc");
        Files.writeString(input, "content");

        for (int i = 0; i < 3; i++) {
            CryptoRequest badReq = CryptoRequest.builder()
                    .mode(CryptoRequest.Mode.ENCRYPT)
                    .algorithm(CryptoRequest.Algorithm.AES_GCM)
                    .inputPath(input)
                    .outputPath(output)
                    .passphrase(new char[0])
                    .build();
            assertThrows(AccessValidator.AccessDeniedException.class, () -> validator.validateCredentials(badReq));
        }

        assertTrue(validator.isLocked());
        CryptoRequest lockedReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.ENCRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(input)
                .outputPath(output)
                .passphrase("valid-pass".toCharArray())
                .build();
        assertThrows(AccessValidator.AccessDeniedException.class, () -> validator.validateCredentials(lockedReq));
        lockedReq.wipeSecrets();

        validator.unlock();
        assertFalse(validator.isLocked());
        assertEquals(0, validator.getFailedAttempts());
    }

    @Test
    void chunkedStreamingIntegrityAndAuditLogPersistence() throws Exception {
        Path input = tempDir.resolve("stream.bin");
        Path encrypted = tempDir.resolve("stream.bin.enc");
        Path decrypted = tempDir.resolve("stream.bin.dec");
        Path logFile = tempDir.resolve("logs").resolve("audit.log");

        byte[] payload = new byte[25_000];
        new SecureRandom().nextBytes(payload);
        Files.write(input, payload);
        String originalSha = FileIntegrityChecker.computeSha256Hex(input);

        AesGcmStrategy strategy = new AesGcmStrategy();
        CryptoRequest encReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.ENCRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(input)
                .outputPath(encrypted)
                .passphrase("stream-passphrase".toCharArray())
                .build();
        OperationResult encRes = strategy.execute(encReq);
        encReq.wipeSecrets();
        assertEquals(FileIntegrityChecker.computeSha256Hex(encrypted), encRes.getSha256Hex());

        CryptoRequest decReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.DECRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(encrypted)
                .outputPath(decrypted)
                .passphrase("stream-passphrase".toCharArray())
                .build();
        OperationResult decRes = strategy.execute(decReq);
        decReq.wipeSecrets();
        assertEquals(originalSha, decRes.getSha256Hex());
        assertEquals(originalSha, FileIntegrityChecker.computeSha256Hex(decrypted));

        AuditRepository repo = new AuditRepository(logFile);
        repo.record(AuditEvent.success(
                CryptoRequest.Mode.ENCRYPT,
                CryptoRequest.Algorithm.AES_GCM,
                input,
                encrypted,
                encRes.getSha256Hex(),
                encRes.getMessage()
        ));
        repo.record(AuditEvent.failure(
                CryptoRequest.Mode.DECRYPT,
                CryptoRequest.Algorithm.AES_GCM,
                encrypted,
                decrypted,
                "Simulated auth failure"
        ));

        List<String> lines = repo.readAllLines();
        assertEquals(2, lines.size());
        assertTrue(lines.get(0).contains("SUCCESS"));
        assertTrue(lines.get(0).contains(encRes.getSha256Hex()));
        assertTrue(lines.get(1).contains("FAILURE"));
        assertTrue(lines.get(1).contains("Simulated auth failure"));
    }
}
