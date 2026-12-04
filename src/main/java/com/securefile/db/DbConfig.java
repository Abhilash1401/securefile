package com.securefile.db;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Properties;

/**
 * Portable MySQL configuration loaded from {@code config/db.properties}
 * with optional {@code SECUREFILE_DB_*} environment variable overrides so
 * the project can be transferred across laptops without code changes.
 */
public final class DbConfig {

    public static final Path DEFAULT_CONFIG_PATH = Path.of("config", "db.properties");

    private boolean enabled;
    private String host;
    private int port;
    private String database;
    private String username;
    private char[] password;

    public DbConfig(boolean enabled, String host, int port, String database, String username, char[] password) {
        this.enabled = enabled;
        this.host = (host == null || host.isBlank()) ? "localhost" : host.trim();
        this.port = (port <= 0 || port > 65535) ? 3306 : port;
        this.database = sanitizeIdentifier(database, "securefile");
        this.username = (username == null || username.isBlank()) ? "root" : username.trim();
        this.password = password != null ? password.clone() : new char[0];
    }

    public static DbConfig defaults() {
        return new DbConfig(true, "localhost", 3306, "securefile", "root", new char[0]);
    }

    public static DbConfig load(Path configPath) {
        Properties props = new Properties();
        if (configPath != null && Files.exists(configPath)) {
            try (InputStream in = Files.newInputStream(configPath)) {
                props.load(in);
            } catch (IOException ignored) {
                // Fall back to defaults + environment variables
            }
        }

        boolean enabled = Boolean.parseBoolean(
                envOrProp("SECUREFILE_DB_ENABLED", props.getProperty("db.enabled", "true")));
        String host = envOrProp("SECUREFILE_DB_HOST", props.getProperty("db.host", "localhost"));
        int port = parsePort(envOrProp("SECUREFILE_DB_PORT", props.getProperty("db.port", "3306")));
        String dbName = envOrProp("SECUREFILE_DB_NAME", props.getProperty("db.name", "securefile"));
        String user = envOrProp("SECUREFILE_DB_USER", props.getProperty("db.user", "root"));
        String pass = envOrProp("SECUREFILE_DB_PASS", props.getProperty("db.password", ""));

        return new DbConfig(enabled, host, port, dbName, user, pass.toCharArray());
    }

    public void save(Path configPath) throws IOException {
        Path parent = configPath.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Properties props = new Properties();
        props.setProperty("db.enabled", Boolean.toString(enabled));
        props.setProperty("db.host", host);
        props.setProperty("db.port", Integer.toString(port));
        props.setProperty("db.name", database);
        props.setProperty("db.user", username);
        props.setProperty("db.password", password != null ? new String(password) : "");

        try (OutputStream out = Files.newOutputStream(configPath)) {
            props.store(out, "SecureFile Portable MySQL Configuration");
        }
    }

    public String buildServerJdbcUrl() {
        return String.format(
                "jdbc:mysql://%s:%d/?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC&connectTimeout=3000",
                host, port
        );
    }

    public String buildDatabaseJdbcUrl() {
        return String.format(
                "jdbc:mysql://%s:%d/%s?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC&connectTimeout=3000",
                host, port, database
        );
    }

    public boolean isEnabled() {
        return enabled;
    }

    public String getHost() {
        return host;
    }

    public int getPort() {
        return port;
    }

    public String getDatabase() {
        return database;
    }

    public String getUsername() {
        return username;
    }

    public char[] getPassword() {
        return password != null ? password.clone() : new char[0];
    }

    public void wipePassword() {
        if (password != null) {
            Arrays.fill(password, '\0');
            password = new char[0];
        }
    }

    private static String envOrProp(String envKey, String fallback) {
        String val = System.getenv(envKey);
        return (val != null && !val.isBlank()) ? val.trim() : fallback.trim();
    }

    private static int parsePort(String raw) {
        try {
            int p = Integer.parseInt(raw.trim());
            return (p > 0 && p <= 65535) ? p : 3306;
        } catch (NumberFormatException e) {
            return 3306;
        }
    }

    private static String sanitizeIdentifier(String raw, String fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        String cleaned = raw.trim().replaceAll("[^a-zA-Z0-9_]", "");
        return cleaned.isEmpty() ? fallback : cleaned;
    }
}
