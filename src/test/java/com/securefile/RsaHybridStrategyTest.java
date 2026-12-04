package com.securefile;

import com.securefile.crypto.RsaHybridStrategy;
import com.securefile.model.CryptoRequest;
import com.securefile.model.OperationResult;
import com.securefile.security.KeyManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RsaHybridStrategyTest {

    @TempDir
    Path tempDir;

    private final RsaHybridStrategy strategy = new RsaHybridStrategy();

    @Test
    void smallFileRoundTripWithPemKeys() throws Exception {
        KeyPair keyPair = KeyManager.generateRsaKeyPair();
        Path pubPath = tempDir.resolve("public.pem");
        Path privPath = tempDir.resolve("private.pem");
        KeyManager.savePublicKey(keyPair.getPublic(), pubPath);
        KeyManager.savePrivateKey(keyPair.getPrivate(), privPath);

        PublicKey loadedPub = KeyManager.loadPublicKey(pubPath);
        PrivateKey loadedPriv = KeyManager.loadPrivateKey(privPath);

        Path plain = tempDir.resolve("small.txt");
        Path encrypted = tempDir.resolve("small.rsa.enc");
        Path decrypted = tempDir.resolve("small.rsa.dec");
        byte[] original = "Small RSA-Hybrid payload".getBytes(StandardCharsets.UTF_8);
        Files.write(plain, original);

        CryptoRequest encReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.ENCRYPT)
                .algorithm(CryptoRequest.Algorithm.RSA_HYBRID)
                .inputPath(plain)
                .outputPath(encrypted)
                .rsaPublicKey(loadedPub)
                .build();
        OperationResult encRes = strategy.execute(encReq);
        assertTrue(encRes.isSuccess());

        CryptoRequest decReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.DECRYPT)
                .algorithm(CryptoRequest.Algorithm.RSA_HYBRID)
                .inputPath(encrypted)
                .outputPath(decrypted)
                .rsaPrivateKey(loadedPriv)
                .build();
        OperationResult decRes = strategy.execute(decReq);
        assertTrue(decRes.isSuccess());
        assertArrayEquals(original, Files.readAllBytes(decrypted));
    }

    @Test
    void multiChunkFileRoundTrip() throws Exception {
        KeyPair keyPair = KeyManager.generateRsaKeyPair();
        Path plain = tempDir.resolve("large.bin");
        Path encrypted = tempDir.resolve("large.rsa.enc");
        Path decrypted = tempDir.resolve("large.rsa.dec");

        // > 3x the 8192-byte stream buffer size
        byte[] original = new byte[28_500];
        new SecureRandom().nextBytes(original);
        Files.write(plain, original);

        CryptoRequest encReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.ENCRYPT)
                .algorithm(CryptoRequest.Algorithm.RSA_HYBRID)
                .inputPath(plain)
                .outputPath(encrypted)
                .rsaPublicKey(keyPair.getPublic())
                .build();
        assertTrue(strategy.execute(encReq).isSuccess());

        CryptoRequest decReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.DECRYPT)
                .algorithm(CryptoRequest.Algorithm.RSA_HYBRID)
                .inputPath(encrypted)
                .outputPath(decrypted)
                .rsaPrivateKey(keyPair.getPrivate())
                .build();
        assertTrue(strategy.execute(decReq).isSuccess());

        assertArrayEquals(original, Files.readAllBytes(decrypted));
    }

    @Test
    void wrongPrivateKeyIsRejected() throws Exception {
        KeyPair kp1 = KeyManager.generateRsaKeyPair();
        KeyPair kp2 = KeyManager.generateRsaKeyPair();

        Path plain = tempDir.resolve("secret.bin");
        Path encrypted = tempDir.resolve("secret.rsa.enc");
        Path decrypted = tempDir.resolve("secret.rsa.dec");
        Files.writeString(plain, "RSA-Hybrid wrong key test");

        CryptoRequest encReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.ENCRYPT)
                .algorithm(CryptoRequest.Algorithm.RSA_HYBRID)
                .inputPath(plain)
                .outputPath(encrypted)
                .rsaPublicKey(kp1.getPublic())
                .build();
        strategy.execute(encReq);

        CryptoRequest decReq = CryptoRequest.builder()
                .mode(CryptoRequest.Mode.DECRYPT)
                .algorithm(CryptoRequest.Algorithm.RSA_HYBRID)
                .inputPath(encrypted)
                .outputPath(decrypted)
                .rsaPrivateKey(kp2.getPrivate())
                .build();

        assertThrows(GeneralSecurityException.class, () -> strategy.execute(decReq));
        assertFalse(Files.exists(decrypted));
    }
}
