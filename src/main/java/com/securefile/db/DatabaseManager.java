package com.securefile.db;

import com.securefile.audit.AuditEvent;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Manages portable MySQL connectivity, automatic schema/table creation on any laptop,
 * and persistence for audit logs and RSA key metadata.
 * <p>
 * If MySQL is unavailable or unconfigured on a host, operations degrade gracefully
 * without crashing the application.
 */
public final class DatabaseManager {

    private final Path configPath;
    private DbConfig config;
    private volatile boolean connected;
    private volatile String lastError = "Not initialized";
    private final String hostName;

    public DatabaseManager() {
        this(DbConfig.DEFAULT_CONFIG_PATH);
    }

    public DatabaseManager(Path configPath) {
        this.configPath = configPath;
        this.config = DbConfig.load(configPath);
        this.hostName = resolveHostName();
    }

    public synchronized DbConfig getConfig() {
        return config;
    }

    public Path getConfigPath() {
        return configPath;
    }

    public boolean isConnected() {
        return connected;
    }

    public String getLastError() {
        return lastError;
    }

    /**
     * Attempts to connect to the configured MySQL server, create the database if missing,
     * and ensure all required tables exist.
     */
    public synchronized boolean initialize() {
        if (!config.isEnabled()) {
            connected = false;
            lastError = "MySQL disabled in configuration";
            return false;
        }

        char[] passChars = config.getPassword();
        String pass = new String(passChars);
        java.util.Arrays.fill(passChars, '\0');

        try {
            try (Connection serverConn = DriverManager.getConnection(
                    config.buildServerJdbcUrl(), config.getUsername(), pass);
                 Statement stmt = serverConn.createStatement()) {
                stmt.executeUpdate("CREATE DATABASE IF NOT EXISTS `" + config.getDatabase()
                        + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
            }

            try (Connection dbConn = DriverManager.getConnection(
                    config.buildDatabaseJdbcUrl(), config.getUsername(), pass)) {
                ensureSchema(dbConn);
            }

            connected = true;
            lastError = null;
            return true;
        } catch (SQLException e) {
            connected = false;
            lastError = e.getMessage();
            return false;
        }
    }

    /**
     * Tests a new configuration, saves it to {@code config/db.properties} if valid (or when requested),
     * and re-initializes the connection.
     */
    public synchronized boolean configureAndConnect(DbConfig newConfig, boolean saveToFile) throws IOException {
        this.config = newConfig;
        boolean ok = initialize();
        if (ok && saveToFile) {
            newConfig.save(configPath);
        }
        return ok;
    }

    public synchronized void recordAuditEvent(AuditEvent event) {
        if (!connected || event == null) {
            return;
        }
        String sql = "INSERT INTO audit_events "
                + "(event_timestamp, status, mode, algorithm, input_path, output_path, sha256_hex, reason, host_name) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, event.getTimestamp().toString());
            ps.setString(2, event.getStatus().name());
            ps.setString(3, event.getMode() != null ? event.getMode().name() : "-");
            ps.setString(4, event.getAlgorithm() != null ? event.getAlgorithm().name() : "-");
            ps.setString(5, truncate(event.getInputPath(), 512));
            ps.setString(6, truncate(event.getOutputPath(), 512));
            ps.setString(7, truncate(event.getSha256Hex(), 64));
            ps.setString(8, event.getReason());
            ps.setString(9, truncate(hostName, 128));
            ps.executeUpdate();
        } catch (SQLException e) {
            connected = false;
            lastError = e.getMessage();
        }
    }

    public synchronized List<String> readAuditLogLines(int limit) {
        List<String> lines = new ArrayList<>();
        if (!connected) {
            return lines;
        }
        String sql = "SELECT event_timestamp, status, mode, algorithm, input_path, output_path, sha256_hex, reason "
                + "FROM audit_events ORDER BY id DESC LIMIT ?";
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, Math.max(1, limit));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    lines.add(String.format(
                            "%s | %s | %s | %s | in=%s | out=%s | sha256=%s | reason=%s",
                            rs.getString(1),
                            rs.getString(2),
                            rs.getString(3),
                            rs.getString(4),
                            rs.getString(5),
                            rs.getString(6),
                            rs.getString(7),
                            rs.getString(8)
                    ));
                }
            }
        } catch (SQLException e) {
            connected = false;
            lastError = e.getMessage();
        }
        return lines;
    }

    public synchronized void recordRsaKeyPair(String alias, Path pubPath, Path privPath) {
        if (!connected) {
            return;
        }
        String sql = "INSERT INTO key_registry (alias, algorithm, public_key_path, private_key_path, created_at) "
                + "VALUES (?, 'RSA-2048', ?, ?, ?)";
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, truncate(alias, 128));
            ps.setString(2, truncate(pubPath.toAbsolutePath().toString(), 512));
            ps.setString(3, privPath != null ? truncate(privPath.toAbsolutePath().toString(), 512) : null);
            ps.setString(4, Instant.now().toString());
            ps.executeUpdate();
        } catch (SQLException e) {
            connected = false;
            lastError = e.getMessage();
        }
    }

    private Connection openConnection() throws SQLException {
        char[] passChars = config.getPassword();
        String pass = new String(passChars);
        java.util.Arrays.fill(passChars, '\0');
        return DriverManager.getConnection(config.buildDatabaseJdbcUrl(), config.getUsername(), pass);
    }

    private static void ensureSchema(Connection conn) throws SQLException {
        try (Statement stmt = conn.createStatement()) {
            stmt.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS audit_events (
                        id BIGINT AUTO_INCREMENT PRIMARY KEY,
                        event_timestamp VARCHAR(40) NOT NULL,
                        status VARCHAR(16) NOT NULL,
                        mode VARCHAR(16),
                        algorithm VARCHAR(32),
                        input_path VARCHAR(512),
                        output_path VARCHAR(512),
                        sha256_hex VARCHAR(64),
                        reason TEXT,
                        host_name VARCHAR(128)
                    )
                    """);

            stmt.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS key_registry (
                        id BIGINT AUTO_INCREMENT PRIMARY KEY,
                        alias VARCHAR(128) NOT NULL,
                        algorithm VARCHAR(32) NOT NULL,
                        public_key_path VARCHAR(512) NOT NULL,
                        private_key_path VARCHAR(512),
                        created_at VARCHAR(40) NOT NULL
                    )
                    """);
        }
    }

    private static String resolveHostName() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            return "unknown-host";
        }
    }

    private static String truncate(String val, int maxLen) {
        if (val == null) {
            return null;
        }
        return val.length() <= maxLen ? val : val.substring(0, maxLen);
    }
}
