package com.securefile.audit;

import com.securefile.db.DatabaseManager;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Thread-safe repository that persists {@link AuditEvent} records to the local
 * audit log file and, when connected, to the portable MySQL {@code audit_events} table.
 */
public final class AuditRepository {

    public static final Path DEFAULT_LOG_PATH = Path.of("logs", "securefile-audit.log");

    private final Path logFilePath;
    private final DatabaseManager databaseManager;

    public AuditRepository() {
        this(DEFAULT_LOG_PATH, null);
    }

    public AuditRepository(Path logFilePath) {
        this(logFilePath, null);
    }

    public AuditRepository(Path logFilePath, DatabaseManager databaseManager) {
        this.logFilePath = Objects.requireNonNull(logFilePath, "logFilePath must not be null");
        this.databaseManager = databaseManager;
    }

    public Path getLogFilePath() {
        return logFilePath;
    }

    /**
     * Appends an {@link AuditEvent} to the local log file and records it in MySQL if connected.
     */
    public synchronized void record(AuditEvent event) throws IOException {
        Objects.requireNonNull(event, "event must not be null");
        Path parent = logFilePath.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        String line = event.toLogLine() + System.lineSeparator();
        Files.writeString(
                logFilePath,
                line,
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND
        );

        if (databaseManager != null && databaseManager.isConnected()) {
            databaseManager.recordAuditEvent(event);
        }
    }

    /**
     * Reads audit log lines from MySQL when connected, falling back to the local log file.
     */
    public synchronized List<String> readAllLines() throws IOException {
        if (databaseManager != null && databaseManager.isConnected()) {
            List<String> dbLines = databaseManager.readAuditLogLines(500);
            if (!dbLines.isEmpty()) {
                return dbLines;
            }
        }
        if (!Files.exists(logFilePath)) {
            return Collections.emptyList();
        }
        return Files.readAllLines(logFilePath, StandardCharsets.UTF_8);
    }
}
