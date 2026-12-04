package com.securefile.security;

import com.securefile.model.CryptoRequest;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Enforces credential/key authentication, lockout protection, and pre-flight
 * file system validation before any cryptographic operation is executed.
 */
public final class AccessValidator {

    public static final int DEFAULT_MAX_FAILED_ATTEMPTS = 3;
    public static final int MIN_PASSPHRASE_LENGTH = 4;

    private final int maxFailedAttempts;
    private int failedAttempts;
    private boolean locked;

    public AccessValidator() {
        this(DEFAULT_MAX_FAILED_ATTEMPTS);
    }

    public AccessValidator(int maxFailedAttempts) {
        if (maxFailedAttempts < 1) {
            throw new IllegalArgumentException("maxFailedAttempts must be >= 1");
        }
        this.maxFailedAttempts = maxFailedAttempts;
    }

    public synchronized boolean isLocked() {
        return locked;
    }

    public synchronized int getFailedAttempts() {
        return failedAttempts;
    }

    public int getMaxFailedAttempts() {
        return maxFailedAttempts;
    }

    /**
     * Records a failed authentication or decryption attempt, locking access once
     * {@link #maxFailedAttempts} is reached.
     */
    public synchronized void recordAuthFailure() {
        failedAttempts++;
        if (failedAttempts >= maxFailedAttempts) {
            locked = true;
        }
    }

    /**
     * Resets the failed-attempt counter on successful authentication.
     */
    public synchronized void recordAuthSuccess() {
        failedAttempts = 0;
        locked = false;
    }

    /**
     * Unlocks the validator after lock-screen verification.
     */
    public synchronized void unlock() {
        failedAttempts = 0;
        locked = false;
    }

    /**
     * Runs both credential validation and pre-flight file validation.
     *
     * @param request cryptographic request to validate
     * @throws AccessDeniedException if locked or credentials/keys are missing/invalid
     * @throws ValidationException   if input/output paths fail pre-flight checks
     */
    public void validateAll(CryptoRequest request) throws AccessDeniedException, ValidationException {
        validateCredentials(request);
        validateFiles(request);
    }

    /**
     * Validates that the application is not locked and that required credentials
     * or keys are present for the selected mode and algorithm.
     */
    public synchronized void validateCredentials(CryptoRequest request) throws AccessDeniedException {
        if (locked) {
            throw new AccessDeniedException(
                    "Access Denied: Application is locked after " + failedAttempts + " failed authentication attempts.");
        }
        if (request == null) {
            recordAuthFailure();
            throw new AccessDeniedException("Access Denied: Request must not be null.");
        }

        if (request.getAlgorithm() == CryptoRequest.Algorithm.AES_GCM) {
            boolean hasPassphrase = request.getPassphrase() != null && request.getPassphrase().length > 0;
            boolean hasRawKey = request.getRawKey() != null && request.getRawKey().length > 0;
            if (!hasPassphrase && !hasRawKey) {
                recordAuthFailure();
                throw new AccessDeniedException("Access Denied: Passphrase or 256-bit AES key is required.");
            }
            if (hasPassphrase && request.getMode() == CryptoRequest.Mode.ENCRYPT
                    && request.getPassphrase().length < MIN_PASSPHRASE_LENGTH) {
                recordAuthFailure();
                throw new AccessDeniedException(
                        "Access Denied: Passphrase must be at least " + MIN_PASSPHRASE_LENGTH + " characters.");
            }
            if (hasRawKey && request.getRawKey().length != KeyManager.AES_KEY_BYTES) {
                recordAuthFailure();
                throw new AccessDeniedException(
                        "Access Denied: Raw AES key must be exactly 32 bytes (256 bits).");
            }
        } else if (request.getAlgorithm() == CryptoRequest.Algorithm.RSA_HYBRID) {
            if (request.getMode() == CryptoRequest.Mode.ENCRYPT && request.getRsaPublicKey() == null) {
                recordAuthFailure();
                throw new AccessDeniedException("Access Denied: RSA public key is required for encryption.");
            }
            if (request.getMode() == CryptoRequest.Mode.DECRYPT && request.getRsaPrivateKey() == null) {
                recordAuthFailure();
                throw new AccessDeniedException("Access Denied: RSA private key is required for decryption.");
            }
        }
    }

    /**
     * Pre-flight validation for input and output file paths.
     */
    public void validateFiles(CryptoRequest request) throws ValidationException {
        Path input = request.getInputPath();
        Path output = request.getOutputPath();

        if (input == null) {
            throw new ValidationException("Input file path must not be null.");
        }
        if (output == null) {
            throw new ValidationException("Output file path must not be null.");
        }
        if (!Files.exists(input)) {
            throw new ValidationException("Input file does not exist: " + input);
        }
        if (!Files.isRegularFile(input)) {
            throw new ValidationException("Input path is not a regular file: " + input);
        }
        if (!Files.isReadable(input)) {
            throw new ValidationException("Input file is not readable: " + input);
        }
        try {
            if (Files.size(input) <= 0) {
                throw new ValidationException("Input file is empty (0 bytes): " + input);
            }
        } catch (IOException e) {
            throw new ValidationException("Unable to inspect input file size: " + e.getMessage(), e);
        }

        Path normalizedIn = input.toAbsolutePath().normalize();
        Path normalizedOut = output.toAbsolutePath().normalize();
        if (normalizedIn.equals(normalizedOut)) {
            throw new ValidationException("Output path must be different from input path.");
        }

        if (Files.exists(output)) {
            if (Files.isDirectory(output)) {
                throw new ValidationException("Output path points to a directory: " + output);
            }
            if (!request.isOverwrite()) {
                throw new ValidationException(
                        "Target output file already exists (enable overwrite to replace): " + output);
            }
            if (!Files.isWritable(output)) {
                throw new ValidationException("Target output file is not writable: " + output);
            }
        } else {
            Path parent = normalizedOut.getParent();
            if (parent != null && Files.exists(parent) && !Files.isDirectory(parent)) {
                throw new ValidationException("Output parent path is not a directory: " + parent);
            }
            if (parent != null && Files.exists(parent) && !Files.isWritable(parent)) {
                throw new ValidationException("Output directory is not writable: " + parent);
            }
        }
    }

    /**
     * Thrown when authentication fails or the application enters a locked state.
     */
    public static final class AccessDeniedException extends Exception {
        public AccessDeniedException(String message) {
            super(message);
        }

        public AccessDeniedException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * Thrown when pre-flight file or path validation fails.
     */
    public static final class ValidationException extends Exception {
        public ValidationException(String message) {
            super(message);
        }

        public ValidationException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
