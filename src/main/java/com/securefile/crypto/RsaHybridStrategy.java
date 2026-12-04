package com.securefile.crypto;

import com.securefile.io.BufferedStreamProcessor;
import com.securefile.model.CryptoRequest;
import com.securefile.model.OperationResult;
import com.securefile.security.KeyManager;

import javax.crypto.AEADBadTagException;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * RSA Hybrid file encryption and decryption strategy.
 * <p>
 * Generates a fresh 256-bit AES key per file, encrypts the file stream using
 * {@code AES/GCM/NoPadding}, and wraps the AES key using
 * {@code RSA/ECB/OAEPWithSHA-256AndMGF1Padding}.
 * <p>
 * Binary format:
 * <pre>
 * [4B Magic "SFRH"][1B Version 0x01][4B WrappedKeyLen][WrappedKey][1B IvLen][IV][Ciphertext + 16B GCM Tag]
 * </pre>
 */
public final class RsaHybridStrategy implements CryptoStrategy {

    private static final String RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final String AES_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_TAG_BITS = 128;
    private static final byte[] MAGIC = "SFRH".getBytes(StandardCharsets.US_ASCII);
    private static final byte VERSION = 0x01;
    private static final int MAX_WRAPPED_KEY_BYTES = 4096;

    @Override
    public OperationResult execute(CryptoRequest request) throws GeneralSecurityException, IOException {
        long startNanos = System.nanoTime();
        return switch (request.getMode()) {
            case ENCRYPT -> encrypt(request, startNanos);
            case DECRYPT -> decrypt(request, startNanos);
        };
    }

    private OperationResult encrypt(CryptoRequest request, long startNanos)
            throws GeneralSecurityException, IOException {

        SecretKey ephemeralAesKey = KeyManager.generateAesKey();
        byte[] aesKeyBytes = ephemeralAesKey.getEncoded();
        byte[] wrappedKey;
        try {
            Cipher rsaCipher = Cipher.getInstance(RSA_TRANSFORMATION);
            rsaCipher.init(Cipher.ENCRYPT_MODE, request.getRsaPublicKey());
            wrappedKey = rsaCipher.doFinal(aesKeyBytes);
        } finally {
            if (aesKeyBytes != null) {
                Arrays.fill(aesKeyBytes, (byte) 0);
            }
        }

        byte[] iv = KeyManager.generateGcmIv();
        byte[] header = buildHeader(wrappedKey, iv);

        Cipher aesCipher = Cipher.getInstance(AES_TRANSFORMATION);
        aesCipher.init(Cipher.ENCRYPT_MODE, ephemeralAesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
        aesCipher.updateAAD(header);

        String sha256Hex = BufferedStreamProcessor.encryptStream(
                request.getInputPath(),
                request.getOutputPath(),
                header,
                aesCipher
        );

        long durationMs = (System.nanoTime() - startNanos) / 1_000_000L;
        return OperationResult.success(
                "RSA-Hybrid encryption completed successfully.",
                request.getOutputPath(),
                sha256Hex,
                durationMs
        );
    }

    private OperationResult decrypt(CryptoRequest request, long startNanos)
            throws GeneralSecurityException, IOException {

        try (BufferedInputStream bufferedIn = new BufferedInputStream(
                Files.newInputStream(request.getInputPath()), BufferedStreamProcessor.BUFFER_SIZE)) {

            ParsedHeader parsed = readHeader(bufferedIn);

            Cipher rsaCipher = Cipher.getInstance(RSA_TRANSFORMATION);
            rsaCipher.init(Cipher.DECRYPT_MODE, request.getRsaPrivateKey());
            byte[] aesKeyBytes = rsaCipher.doFinal(parsed.wrappedKey);

            SecretKey ephemeralAesKey;
            try {
                if (aesKeyBytes.length != KeyManager.AES_KEY_BYTES) {
                    throw new GeneralSecurityException("Unwrapped AES key has invalid length: " + aesKeyBytes.length);
                }
                ephemeralAesKey = new SecretKeySpec(aesKeyBytes, "AES");
            } finally {
                Arrays.fill(aesKeyBytes, (byte) 0);
            }

            Cipher aesCipher = Cipher.getInstance(AES_TRANSFORMATION);
            aesCipher.init(Cipher.DECRYPT_MODE, ephemeralAesKey, new GCMParameterSpec(GCM_TAG_BITS, parsed.iv));
            aesCipher.updateAAD(parsed.rawHeader);

            String sha256Hex;
            try {
                sha256Hex = BufferedStreamProcessor.decryptStream(bufferedIn, request.getOutputPath(), aesCipher);
            } catch (IOException e) {
                if (isAuthenticationFailure(e)) {
                    throw new AEADBadTagException("Authentication failed: wrong key or tampered RSA-hybrid ciphertext.");
                }
                throw e;
            }

            long durationMs = (System.nanoTime() - startNanos) / 1_000_000L;
            return OperationResult.success(
                    "RSA-Hybrid decryption completed successfully.",
                    request.getOutputPath(),
                    sha256Hex,
                    durationMs
            );
        }
    }

    private static byte[] buildHeader(byte[] wrappedKey, byte[] iv) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(10 + wrappedKey.length + iv.length);
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            dos.write(MAGIC);
            dos.writeByte(VERSION);
            dos.writeInt(wrappedKey.length);
            dos.write(wrappedKey);
            dos.writeByte(iv.length);
            dos.write(iv);
        }
        return baos.toByteArray();
    }

    private static ParsedHeader readHeader(BufferedInputStream in) throws IOException, GeneralSecurityException {
        DataInputStream dis = new DataInputStream(in);
        byte[] magic = new byte[MAGIC.length];
        try {
            dis.readFully(magic);
        } catch (EOFException e) {
            throw new GeneralSecurityException("Invalid RSA-Hybrid file: truncated header.", e);
        }
        if (!Arrays.equals(MAGIC, magic)) {
            throw new GeneralSecurityException("Invalid RSA-Hybrid file format (bad magic bytes).");
        }

        byte version = dis.readByte();
        if (version != VERSION) {
            throw new GeneralSecurityException("Unsupported RSA-Hybrid format version: " + version);
        }

        int wrappedKeyLen = dis.readInt();
        if (wrappedKeyLen <= 0 || wrappedKeyLen > MAX_WRAPPED_KEY_BYTES) {
            throw new GeneralSecurityException("Invalid wrapped key length in header: " + wrappedKeyLen);
        }
        byte[] wrappedKey = new byte[wrappedKeyLen];
        dis.readFully(wrappedKey);

        int ivLen = dis.readUnsignedByte();
        if (ivLen != KeyManager.GCM_IV_BYTES) {
            throw new GeneralSecurityException("Invalid IV length in header: " + ivLen);
        }
        byte[] iv = new byte[ivLen];
        dis.readFully(iv);

        byte[] rawHeader = buildHeader(wrappedKey, iv);
        return new ParsedHeader(wrappedKey, iv, rawHeader);
    }

    private static boolean isAuthenticationFailure(Throwable throwable) {
        Throwable current = throwable;
        while (current != null) {
            if (current instanceof AEADBadTagException || current instanceof BadPaddingException) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }

    private record ParsedHeader(byte[] wrappedKey, byte[] iv, byte[] rawHeader) {
    }
}
