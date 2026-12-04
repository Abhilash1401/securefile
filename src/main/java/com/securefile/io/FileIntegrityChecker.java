package com.securefile.io;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Computes SHA-256 cryptographic digests over files using chunked streaming I/O
 * so arbitrary file sizes are supported with constant memory usage.
 */
public final class FileIntegrityChecker {

    public static final int DEFAULT_BUFFER_SIZE = 8192;

    private FileIntegrityChecker() {
    }

    /**
     * Computes the lowercase hexadecimal SHA-256 digest of the given file.
     *
     * @param filePath path to the regular readable file
     * @return 64-character lowercase hex SHA-256 digest
     * @throws IOException if reading the file fails
     */
    public static String computeSha256Hex(Path filePath) throws IOException {
        MessageDigest digest = newSha256Digest();
        byte[] buffer = new byte[DEFAULT_BUFFER_SIZE];
        try (InputStream in = new BufferedInputStream(Files.newInputStream(filePath), DEFAULT_BUFFER_SIZE)) {
            int bytesRead;
            while ((bytesRead = in.read(buffer)) != -1) {
                digest.update(buffer, 0, bytesRead);
            }
        }
        return toHex(digest.digest());
    }

    public static MessageDigest newSha256Digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm unavailable in JVM", e);
        }
    }

    public static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
