package com.securefile.io;

import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.DigestOutputStream;
import java.security.MessageDigest;

/**
 * Chunked stream processor for file encryption and decryption.
 * Uses {@value #BUFFER_SIZE}-byte buffers and {@link CipherInputStream}/{@link CipherOutputStream}
 * so files are never loaded entirely into memory.
 */
public final class BufferedStreamProcessor {

    public static final int BUFFER_SIZE = 8192;

    /**
     * Callback to write a format header to the output stream before encrypted payload bytes.
     */
    @FunctionalInterface
    public interface HeaderWriter {
        void writeHeader(OutputStream out) throws IOException;
    }

    private BufferedStreamProcessor() {
    }

    /**
     * Encrypts {@code inputPath} to {@code outputPath} in {@value #BUFFER_SIZE}-byte chunks.
     * Writes the format header first, then streams ciphertext through {@link CipherOutputStream},
     * computing the SHA-256 digest of the resulting output file.
     *
     * @param inputPath    source plaintext file
     * @param outputPath   target encrypted file
     * @param header       pre-serialized binary header bytes
     * @param cipher       initialized encryption {@link Cipher}
     * @return lowercase hex SHA-256 digest of the written output file
     * @throws IOException if an I/O or cipher error occurs
     */
    public static String encryptStream(
            Path inputPath,
            Path outputPath,
            byte[] header,
            Cipher cipher) throws IOException {

        Path parent = outputPath.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }

        MessageDigest sha256 = FileIntegrityChecker.newSha256Digest();
        Path tempOut = Files.createTempFile(parent != null ? parent : Path.of("."), ".securefile-enc-", ".tmp");
        byte[] buffer = new byte[BUFFER_SIZE];

        try {
            try (InputStream in = new BufferedInputStream(Files.newInputStream(inputPath), BUFFER_SIZE);
                 DigestOutputStream digestOut = new DigestOutputStream(
                         new BufferedOutputStream(Files.newOutputStream(tempOut), BUFFER_SIZE), sha256)) {

                digestOut.write(header);
                // Close CipherOutputStream to finalize GCM tag without closing digestOut prematurely?
                // Closing CipherOutputStream closes the wrapped stream, so we close it in the inner try
                // and compute digest afterwards or let it close digestOut cleanly.
                try (CipherOutputStream cipherOut = new CipherOutputStream(digestOut, cipher)) {
                    int bytesRead;
                    while ((bytesRead = in.read(buffer)) != -1) {
                        cipherOut.write(buffer, 0, bytesRead);
                    }
                    cipherOut.flush();
                }
            }
            Files.move(tempOut, outputPath, StandardCopyOption.REPLACE_EXISTING);
            return FileIntegrityChecker.toHex(sha256.digest());
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(tempOut);
            throw e;
        }
    }

    /**
     * Decrypts the remainder of {@code encryptedStream} (positioned immediately after the header)
     * into {@code outputPath} in {@value #BUFFER_SIZE}-byte chunks.
     * Uses a temporary file and only replaces {@code outputPath} after stream completion and
     * authentication tag verification succeed.
     *
     * @param encryptedStream buffered input stream positioned at start of ciphertext
     * @param outputPath      target decrypted file
     * @param cipher          initialized decryption {@link Cipher}
     * @return lowercase hex SHA-256 digest of the decrypted output file
     * @throws IOException if decryption or authentication fails
     */
    public static String decryptStream(
            BufferedInputStream encryptedStream,
            Path outputPath,
            Cipher cipher) throws IOException {

        Path parent = outputPath.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }

        MessageDigest sha256 = FileIntegrityChecker.newSha256Digest();
        Path tempOut = Files.createTempFile(parent != null ? parent : Path.of("."), ".securefile-dec-", ".tmp");
        byte[] buffer = new byte[BUFFER_SIZE];

        try {
            try (CipherInputStream cipherIn = new CipherInputStream(encryptedStream, cipher);
                 DigestOutputStream digestOut = new DigestOutputStream(
                         new BufferedOutputStream(Files.newOutputStream(tempOut), BUFFER_SIZE), sha256)) {
                int bytesRead;
                while ((bytesRead = cipherIn.read(buffer)) != -1) {
                    digestOut.write(buffer, 0, bytesRead);
                }
                digestOut.flush();
            }
            Files.move(tempOut, outputPath, StandardCopyOption.REPLACE_EXISTING);
            return FileIntegrityChecker.toHex(sha256.digest());
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(tempOut);
            throw e;
        }
    }
}
