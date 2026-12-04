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
 * AES-256-GCM file encryption and decryption strategy.
 * <p>
 * Binary format:
 * <pre>
 * [4B Magic "SFAG"][1B Version 0x01][1B KeyMode][1B SaltLen][Salt][1B IvLen][IV][Ciphertext + 16B GCM Tag]
 * </pre>
 * The full header is bound as Additional Authenticated Data (AAD) to prevent header tampering.
 */
public final class AesGcmStrategy implements CryptoStrategy {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_TAG_BITS = 128;
    private static final byte[] MAGIC = "SFAG".getBytes(StandardCharsets.US_ASCII);
    private static final byte VERSION = 0x01;
    private static final byte KEY_MODE_PASSPHRASE = 0x01;
    private static final byte KEY_MODE_RAW = 0x02;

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

        boolean useRawKey = request.getRawKey() != null && request.getRawKey().length > 0;
        byte keyMode = useRawKey ? KEY_MODE_RAW : KEY_MODE_PASSPHRASE;
        byte[] salt = useRawKey ? new byte[0] : KeyManager.generateSalt();
        byte[] iv = KeyManager.generateGcmIv();

        SecretKey secretKey = useRawKey
                ? KeyManager.secretKeyFromBytes(request.getRawKey())
                : KeyManager.deriveAesKey(request.getPassphrase(), salt);

        byte[] header = buildHeader(keyMode, salt, iv);

        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
        cipher.updateAAD(header);

        String sha256Hex = BufferedStreamProcessor.encryptStream(
                request.getInputPath(),
                request.getOutputPath(),
                header,
                cipher
        );

        long durationMs = (System.nanoTime() - startNanos) / 1_000_000L;
        return OperationResult.success(
                "AES-256-GCM encryption completed successfully.",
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
            SecretKey secretKey;
            if (parsed.keyMode == KEY_MODE_PASSPHRASE) {
                if (request.getPassphrase() == null || request.getPassphrase().length == 0) {
                    throw new GeneralSecurityException("Passphrase is required to decrypt this AES-GCM file.");
                }
                secretKey = KeyManager.deriveAesKey(request.getPassphrase(), parsed.salt);
            } else if (parsed.keyMode == KEY_MODE_RAW) {
                if (request.getRawKey() == null || request.getRawKey().length != KeyManager.AES_KEY_BYTES) {
                    throw new GeneralSecurityException("256-bit raw AES key is required to decrypt this file.");
                }
                secretKey = KeyManager.secretKeyFromBytes(request.getRawKey());
            } else {
                throw new GeneralSecurityException("Unsupported AES-GCM key mode: " + parsed.keyMode);
            }

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(GCM_TAG_BITS, parsed.iv));
            cipher.updateAAD(parsed.rawHeader);

            String sha256Hex;
            try {
                sha256Hex = BufferedStreamProcessor.decryptStream(bufferedIn, request.getOutputPath(), cipher);
            } catch (IOException e) {
                if (isAuthenticationFailure(e)) {
                    throw new AEADBadTagException("Authentication failed: invalid passphrase/key or tampered file.");
                }
                throw e;
            }

            long durationMs = (System.nanoTime() - startNanos) / 1_000_000L;
            return OperationResult.success(
                    "AES-256-GCM decryption completed successfully.",
                    request.getOutputPath(),
                    sha256Hex,
                    durationMs
            );
        }
    }

    private static byte[] buildHeader(byte keyMode, byte[] salt, byte[] iv) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(8 + salt.length + iv.length);
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            dos.write(MAGIC);
            dos.writeByte(VERSION);
            dos.writeByte(keyMode);
            dos.writeByte(salt.length);
            dos.write(salt);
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
            throw new GeneralSecurityException("Invalid AES-GCM file: truncated header.", e);
        }
        if (!Arrays.equals(MAGIC, magic)) {
            throw new GeneralSecurityException("Invalid AES-GCM file format (bad magic bytes).");
        }

        byte version = dis.readByte();
        if (version != VERSION) {
            throw new GeneralSecurityException("Unsupported AES-GCM format version: " + version);
        }

        byte keyMode = dis.readByte();
        int saltLen = dis.readUnsignedByte();
        if (saltLen > 64) {
            throw new GeneralSecurityException("Invalid salt length in header: " + saltLen);
        }
        byte[] salt = new byte[saltLen];
        dis.readFully(salt);

        int ivLen = dis.readUnsignedByte();
        if (ivLen != KeyManager.GCM_IV_BYTES) {
            throw new GeneralSecurityException("Invalid IV length in header: " + ivLen);
        }
        byte[] iv = new byte[ivLen];
        dis.readFully(iv);

        byte[] rawHeader = buildHeader(keyMode, salt, iv);
        return new ParsedHeader(keyMode, salt, iv, rawHeader);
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

    private record ParsedHeader(byte keyMode, byte[] salt, byte[] iv, byte[] rawHeader) {
    }
}
