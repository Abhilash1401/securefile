package com.securefile;

import com.securefile.audit.AuditEvent;
import com.securefile.audit.AuditRepository;
import com.securefile.db.DatabaseManager;
import com.securefile.db.DbConfig;
import com.securefile.model.CryptoRequest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DbConfigAndFallbackTest {

    @TempDir
    Path tempDir;

    @Test
    void configSaveAndLoadRoundTrip() throws Exception {
        Path cfgPath = tempDir.resolve("config").resolve("db.properties");
        DbConfig original = new DbConfig(true, "127.0.0.1", 3307, "securefile_test", "laptop_user", "pw".toCharArray());
        original.save(cfgPath);
        original.wipePassword();

        DbConfig loaded = DbConfig.load(cfgPath);
        assertTrue(loaded.isEnabled());
        assertEquals("127.0.0.1", loaded.getHost());
        assertEquals(3307, loaded.getPort());
        assertEquals("securefile_test", loaded.getDatabase());
        assertEquals("laptop_user", loaded.getUsername());
        assertEquals("pw", new String(loaded.getPassword()));
        loaded.wipePassword();
    }

    @Test
    void offlineMysqlFallsBackCleanlyToLocalAuditLog() throws Exception {
        Path cfgPath = tempDir.resolve("config").resolve("db.properties");
        // Port 1 is unreachable -> tests fast fail & graceful fallback without throwing
        DbConfig unreachable = new DbConfig(true, "127.0.0.1", 1, "securefile", "root", new char[0]);
        unreachable.save(cfgPath);

        DatabaseManager dbManager = new DatabaseManager(cfgPath);
        assertFalse(dbManager.initialize());
        assertFalse(dbManager.isConnected());

        Path logPath = tempDir.resolve("logs").resolve("securefile-audit.log");
        AuditRepository repo = new AuditRepository(logPath, dbManager);
        repo.record(AuditEvent.success(
                CryptoRequest.Mode.ENCRYPT,
                CryptoRequest.Algorithm.AES_GCM,
                tempDir.resolve("a.txt"),
                tempDir.resolve("a.txt.enc"),
                "abc123",
                "Fallback test"
        ));

        List<String> lines = repo.readAllLines();
        assertEquals(1, lines.size());
        assertTrue(lines.get(0).contains("Fallback test"));
    }
}
