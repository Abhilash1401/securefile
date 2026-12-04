package com.securefile.model;

import java.nio.file.Path;

/**
 * Result of a file encryption or decryption operation, including integrity digest
 * and execution duration.
 */
public final class OperationResult {

    private final boolean success;
    private final String message;
    private final Path outputPath;
    private final String sha256Hex;
    private final long durationMs;

    private OperationResult(boolean success, String message, Path outputPath, String sha256Hex, long durationMs) {
        this.success = success;
        this.message = message;
        this.outputPath = outputPath;
        this.sha256Hex = sha256Hex;
        this.durationMs = durationMs;
    }

    public static OperationResult success(String message, Path outputPath, String sha256Hex, long durationMs) {
        return new OperationResult(true, message, outputPath, sha256Hex, durationMs);
    }

    public static OperationResult failure(String message, long durationMs) {
        return new OperationResult(false, message, null, null, durationMs);
    }

    public boolean isSuccess() {
        return success;
    }

    public String getMessage() {
        return message;
    }

    public Path getOutputPath() {
        return outputPath;
    }

    public String getSha256Hex() {
        return sha256Hex;
    }

    public long getDurationMs() {
        return durationMs;
    }
}
