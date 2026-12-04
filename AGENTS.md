# SecureFile Workspace Rules & Architecture Conventions

## 1. Strict Environment & Technology Constraints
- **Pure Java Only:** Target Java 17+ using Gradle (`build.gradle`). Do NOT add Node.js, Python, HTML/CSS/JS, web servers, or Dockerfiles.
- **Database & Zero-Friction Portability:** Use standard `java.sql.*` (JDBC) with `com.mysql:mysql-connector-j` bundled into the runnable JAR. MySQL connection settings live in `config/db.properties` (overridable via `SECUREFILE_DB_*` env vars) with automatic schema creation and automatic fallback to `logs/securefile-audit.log` if MySQL is unavailable on a given laptop. Use JUnit 5 for unit and integration tests.

## 2. Four-Layer Architecture (`com.securefile`)
1. **UI / CLI Layer (`com.securefile.Main`, `com.securefile.ui`)**
   - `Main`: Launches `DashboardFrame` by default, or `CliRunner` when `--cli` or CLI flags are provided.
   - `DashboardFrame`: Swing desktop UI for encryption/decryption, key management, and audit log viewing.
   - `LockScreenDialog`: Modal access-denied / lockout dialog triggered on authentication failures.
   - `CliRunner`: Interactive and flag-based CLI mode.
2. **Security & Access Control Layer (`com.securefile.security`)**
   - `AccessValidator`: Authenticates credentials/keys, manages lockout state, and performs pre-flight file validation (existence, regular non-empty file, readability, output parent permissions, overwrite safety).
   - `KeyManager`: Derives AES-256 keys (`PBKDF2WithHmacSHA256`), generates ephemeral AES-256 keys and RSA-2048 key pairs, and encodes/decodes X.509/PKCS#8 keys.
3. **Cryptography Engine Layer (`com.securefile.crypto`)**
   - `CryptoStrategy` & `CryptoEngineFactory`: Strategy abstraction for `AesGcmStrategy` (`AES/GCM/NoPadding`, 256-bit key, 12-byte random IV, 128-bit tag) and `RsaHybridStrategy` (`RSA/ECB/OAEPWithSHA-256AndMGF1Padding` wrapping a fresh AES-256 key).
4. **Stream I/O & Audit Logging Layer (`com.securefile.io`, `com.securefile.audit`, `com.securefile.model`)**
   - `BufferedStreamProcessor`: Streams files in `8192`-byte chunks via `BufferedInputStream`, `BufferedOutputStream`, `CipherInputStream`, and `CipherOutputStream`.
   - `FileIntegrityChecker`: Computes SHA-256 digests in `8192`-byte chunks.
   - `AuditEvent` & `AuditRepository`: Persists every operation (`SUCCESS` / `FAILURE`, mode, algorithm, paths, SHA-256 digest, reason) to `logs/securefile-audit.log`.

## 3. Memory & Secret Hygiene
- **Never** load entire files into memory (`Files.readAllBytes()` is forbidden for file payloads). Always stream in `8192`-byte chunks.
- Store passphrases in `char[]` and raw key bytes in `byte[]`. Wipe sensitive arrays with `Arrays.fill(..., (byte) 0)` or `Arrays.fill(..., '\0')` in `finally` blocks immediately after use.
- On decryption/authentication failure, delete any partial output file so unauthenticated plaintext is never left on disk.
