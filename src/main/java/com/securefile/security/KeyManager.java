package com.securefile.security;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * Manages cryptographic key derivation, ephemeral key generation, RSA key pair
 * generation, and PEM key serialization with explicit secret wiping.
 */
public final class KeyManager {

    public static final String PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256";
    public static final int PBKDF2_ITERATIONS = 120_000;
    public static final int AES_KEY_BITS = 256;
    public static final int AES_KEY_BYTES = AES_KEY_BITS / 8;
    public static final int SALT_BYTES = 16;
    public static final int GCM_IV_BYTES = 12;
    public static final int RSA_KEY_BITS = 2048;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private KeyManager() {
    }

    /**
     * Derives a 256-bit AES {@link SecretKey} from a passphrase and salt using PBKDF2-HMAC-SHA256.
     */
    public static SecretKey deriveAesKey(char[] passphrase, byte[] salt) throws GeneralSecurityException {
        if (passphrase == null || passphrase.length == 0) {
            throw new IllegalArgumentException("Passphrase must not be empty");
        }
        if (salt == null || salt.length < 8) {
            throw new IllegalArgumentException("Salt must be at least 8 bytes");
        }
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, PBKDF2_ITERATIONS, AES_KEY_BITS);
        byte[] derived = null;
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM);
            derived = factory.generateSecret(spec).getEncoded();
            return new SecretKeySpec(derived, "AES");
        } finally {
            spec.clearPassword();
            if (derived != null) {
                Arrays.fill(derived, (byte) 0);
            }
        }
    }

    /**
     * Wraps a raw 32-byte (256-bit) key into an AES {@link SecretKey}.
     */
    public static SecretKey secretKeyFromBytes(byte[] rawKey) {
        if (rawKey == null || rawKey.length != AES_KEY_BYTES) {
            throw new IllegalArgumentException("Raw AES key must be exactly " + AES_KEY_BYTES + " bytes (256 bits)");
        }
        return new SecretKeySpec(rawKey, "AES");
    }

    /**
     * Generates a cryptographically random 16-byte salt.
     */
    public static byte[] generateSalt() {
        byte[] salt = new byte[SALT_BYTES];
        SECURE_RANDOM.nextBytes(salt);
        return salt;
    }

    /**
     * Generates a cryptographically random 12-byte GCM initialization vector.
     */
    public static byte[] generateGcmIv() {
        byte[] iv = new byte[GCM_IV_BYTES];
        SECURE_RANDOM.nextBytes(iv);
        return iv;
    }

    /**
     * Generates a fresh ephemeral 256-bit AES {@link SecretKey}.
     */
    public static SecretKey generateAesKey() throws NoSuchAlgorithmException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(AES_KEY_BITS, SECURE_RANDOM);
        return generator.generateKey();
    }

    /**
     * Generates a 2048-bit RSA {@link KeyPair}.
     */
    public static KeyPair generateRsaKeyPair() throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(RSA_KEY_BITS, SECURE_RANDOM);
        return generator.generateKeyPair();
    }

    public static void savePublicKey(PublicKey publicKey, Path path) throws IOException {
        writePem(path, "PUBLIC KEY", publicKey.getEncoded());
    }

    public static void savePrivateKey(PrivateKey privateKey, Path path) throws IOException {
        byte[] encoded = privateKey.getEncoded();
        try {
            writePem(path, "PRIVATE KEY", encoded);
        } finally {
            if (encoded != null) {
                Arrays.fill(encoded, (byte) 0);
            }
        }
    }

    public static PublicKey loadPublicKey(Path path) throws IOException, GeneralSecurityException {
        byte[] der = readPem(path, "PUBLIC KEY");
        try {
            X509EncodedKeySpec spec = new X509EncodedKeySpec(der);
            return KeyFactory.getInstance("RSA").generatePublic(spec);
        } finally {
            Arrays.fill(der, (byte) 0);
        }
    }

    public static PrivateKey loadPrivateKey(Path path) throws IOException, GeneralSecurityException {
        byte[] der = readPem(path, "PRIVATE KEY");
        try {
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(der);
            return KeyFactory.getInstance("RSA").generatePrivate(spec);
        } finally {
            Arrays.fill(der, (byte) 0);
        }
    }

    private static void writePem(Path path, String type, byte[] der) throws IOException {
        Path parent = path.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        String base64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der);
        String pem = "-----BEGIN " + type + "-----\n" + base64 + "\n-----END " + type + "-----\n";
        Files.writeString(path, pem, StandardCharsets.US_ASCII);
    }

    private static byte[] readPem(Path path, String expectedType) throws IOException {
        String content = Files.readString(path, StandardCharsets.US_ASCII);
        String beginMarker = "-----BEGIN " + expectedType + "-----";
        String endMarker = "-----END " + expectedType + "-----";
        int start = content.indexOf(beginMarker);
        int end = content.indexOf(endMarker);
        if (start < 0 || end < 0 || end <= start) {
            throw new IOException("Invalid PEM format: expected " + expectedType + " block in " + path);
        }
        String base64Body = content.substring(start + beginMarker.length(), end)
                .replaceAll("\\s+", "");
        return Base64.getDecoder().decode(base64Body);
    }
}
