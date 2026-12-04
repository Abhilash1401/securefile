package com.securefile;

import com.securefile.crypto.AesGcmStrategy;
import com.securefile.model.CryptoRequest;
import com.securefile.model.OperationResult;
import com.securefile.security.KeyManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.AEADBadTagException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AesGcmStrategyTest {

    @TempDir
    Path tempDir;

    private final AesGcmStrategy strategy = new AesGcmStrategy();

    @Test
    void encryptAndDecryptRoundTripWithPassphrase() throws Exception {
        Path plain = tempDir.resolve("secret.txt");
        Path encrypted = tempDir.resolve("secret.txt.enc");
        Path decrypted = tempDir.resolve("secret.dec.txt");

        byte[] original = ("Confidential SecureFile payload\n".repeat(600)).getBytes(StandardCharsets.UTF_8);
        Files.write(plain, original);

        CryptoRequest encReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.ENCRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(plain)
                .outputPath(encrypted)
                .passphrase("correct-horse-battery-staple".toCharArray())
                .build();

        OperationResult encRes = strategy.execute(encReq);
        encReq.wipeSecrets();
        assertTrue(encRes.isSuccess());
        assertTrue(Files.exists(encrypted));

        CryptoRequest decReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.DECRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(encrypted)
                .outputPath(decrypted)
                .passphrase("correct-horse-battery-staple".toCharArray())
                .build();

        OperationResult decRes = strategy.execute(decReq);
        decReq.wipeSecrets();
        assertTrue(decRes.isSuccess());
        assertArrayEquals(original, Files.readAllBytes(decrypted));
    }

    @Test
    void encryptAndDecryptRoundTripWithRawKey() throws Exception {
        Path plain = tempDir.resolve("raw.bin");
        Path encrypted = tempDir.resolve("raw.bin.enc");
        Path decrypted = tempDir.resolve("raw.dec.bin");

        byte[] original = new byte[20_000];
        new SecureRandom().nextBytes(original);
        Files.write(plain, original);

        byte[] rawKey = KeyManager.generateAesKey().getEncoded();

        CryptoRequest encReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.ENCRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(plain)
                .outputPath(encrypted)
                .rawKey(rawKey)
                .build();
        assertTrue(strategy.execute(encReq).isSuccess());
        encReq.wipeSecrets();

        CryptoRequest decReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.DECRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(encrypted)
                .outputPath(decrypted)
                .rawKey(rawKey)
                .build();
        assertTrue(strategy.execute(decReq).isSuccess());
        decReq.wipeSecrets();

        assertArrayEquals(original, Files.readAllBytes(decrypted));
    }

    @Test
    void wrongPassphraseIsRejectedAndLeavesNoOutput() throws Exception {
        Path plain = tempDir.resolve("data.txt");
        Path encrypted = tempDir.resolve("data.enc");
        Path decrypted = tempDir.resolve("data.dec");
        Files.writeString(plain, "Sensitive content for wrong-passphrase test");

        CryptoRequest encReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.ENCRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(plain)
                .outputPath(encrypted)
                .passphrase("right-passphrase".toCharArray())
                .build();
        strategy.execute(encReq);
        encReq.wipeSecrets();

        CryptoRequest decReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.DECRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(encrypted)
                .outputPath(decrypted)
                .passphrase("wrong-passphrase".toCharArray())
                .build();

        assertThrows(AEADBadTagException.class, () -> strategy.execute(decReq));
        decReq.wipeSecrets();
        assertFalse(Files.exists(decrypted), "Partial/unauthenticated plaintext must not remain on disk");
    }

    @Test
    void tamperedCiphertextIsDetected() throws Exception {
        Path plain = tempDir.resolve("tamper.txt");
        Path encrypted = tempDir.resolve("tamper.enc");
        Path decrypted = tempDir.resolve("tamper.dec");
        Files.writeString(plain, "Integrity-protected payload");

        CryptoRequest encReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.ENCRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(plain)
                .outputPath(encrypted)
                .passphrase("tamper-test-key".toCharArray())
                .build();
        strategy.execute(encReq);
        encReq.wipeSecrets();

        byte[] cipherBytes = Files.readAllBytes(encrypted);
        cipherBytes[cipherBytes.length - 5] ^= 0xFF; // flip byte in ciphertext/tag
        Files.write(encrypted, cipherBytes);

        CryptoRequest decReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.DECRYPT)
                .algorithm(CryptoRequest.Algorithm.AES_GCM)
                .inputPath(encrypted)
                .outputPath(decrypted)
                .passphrase("tamper-test-key".toCharArray())
                .build();

        assertThrows(GeneralSecurityException.class, () -> strategy.execute(decReq));
        decReq.wipeSecrets();
        assertFalse(Files.exists(decrypted));
    }
}
