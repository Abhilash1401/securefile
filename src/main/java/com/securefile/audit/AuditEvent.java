package com.securefile.audit;

import com.securefile.model.CryptoRequest;

import java.nio.file.Path;
import java.time.Instant;
import java.util.Objects;

/**
 * Immutable audit record representing a single cryptographic operation attempt.
 */
public final class AuditEvent {

    public enum Status {
        SUCCESS,
        FAILURE
    }

    private final Instant timestamp;
    private final Status status;
    private final CryptoRequest.Mode mode;
    private final CryptoRequest.Algorithm algorithm;
    private final String inputPath;
    private final String outputPath;
    private final String sha256Hex;
    private final String reason;

    private AuditEvent(
            Instant timestamp,
            Status status,
            CryptoRequest.Mode mode,
            CryptoRequest.Algorithm algorithm,
            String inputPath,
            String outputPath,
            String sha256Hex,
            String reason) {
        this.timestamp = Objects.requireNonNull(timestamp, "timestamp must not be null");
        this.status = Objects.requireNonNull(status, "status must not be null");
        this.mode = mode;
        this.algorithm = algorithm;
        this.inputPath = inputPath != null ? inputPath : "-";
        this.outputPath = outputPath != null ? outputPath : "-";
        this.sha256Hex = sha256Hex != null ? sha256Hex : "-";
        this.reason = reason != null ? reason.replace('\n', ' ').replace('\r', ' ') : "-";
    }

    public static AuditEvent success(
            CryptoRequest.Mode mode,
            CryptoRequest.Algorithm algorithm,
            Path inputPath,
            Path outputPath,
            String sha256Hex,
            String message) {
        return new AuditEvent(
                Instant.now(),
                Status.SUCCESS,
                mode,
                algorithm,
                inputPath != null ? inputPath.toString() : "-",
                outputPath != null ? outputPath.toString() : "-",
                sha256Hex,
                message
        );
    }

    public static AuditEvent failure(
            CryptoRequest.Mode mode,
            CryptoRequest.Algorithm algorithm,
            Path inputPath,
            Path outputPath,
            String reason) {
        return new AuditEvent(
                Instant.now(),
                Status.FAILURE,
                mode,
                algorithm,
                inputPath != null ? inputPath.toString() : "-",
                outputPath != null ? outputPath.toString() : "-",
                "-",
                reason
        );
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public Status getStatus() {
        return status;
    }

    public CryptoRequest.Mode getMode() {
        return mode;
    }

    public CryptoRequest.Algorithm getAlgorithm() {
        return algorithm;
    }

    public String getInputPath() {
        return inputPath;
    }

    public String getOutputPath() {
        return outputPath;
    }

    public String getSha256Hex() {
        return sha256Hex;
    }

    public String getReason() {
        return reason;
    }

    public String toLogLine() {
        return String.format(
                "%s | %s | %s | %s | in=%s | out=%s | sha256=%s | reason=%s",
                timestamp,
                status,
                mode != null ? mode : "-",
                algorithm != null ? algorithm : "-",
                inputPath,
                outputPath,
                sha256Hex,
                reason
        );
    }
}
