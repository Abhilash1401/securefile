# SecureFile — Java File Encryption and Decryption Utility

A pure Java 17+ desktop (Swing) and CLI file encryption/decryption utility implementing a 4-layer architecture:
- **UI / CLI Layer:** Modern Swing dashboard (`DashboardFrame`), modal `LockScreenDialog`, and interactive/flag-based `CliRunner`.
- **Security & Access Control:** `AccessValidator` (credential checks, 3-attempt lockout, pre-flight file/overwrite validation) and `KeyManager` (PBKDF2-HMAC-SHA256 at 120,000 iterations, RSA-2048 PEM key generation, `char[]`/`byte[]` memory wiping).
- **Cryptography Engine:**
  - `AES-256-GCM` (`AES/GCM/NoPadding`, 12-byte random IV, 128-bit GCM auth tag, AAD-protected `SFAG` header).
  - `RSA-2048 Hybrid` (ephemeral AES-256 key wrapped with `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`, AAD-protected `SFRH` header).
- **Stream I/O & Audit Logging:** `8192`-byte chunked streaming (`BufferedStreamProcessor`), SHA-256 integrity digests (`FileIntegrityChecker`), and portable MySQL audit/key persistence (`DatabaseManager` / `DbConfig`) with automatic local file fallback (`logs/securefile-audit.log`).

## Quick Start (Single Command)

From the `securefile` directory:

- **Launch Swing GUI:**
  ```powershell
  .\securefile.bat
  ```
- **Launch Interactive CLI:**
  ```powershell
  .\securefile.bat --cli
  ```
- **Configure Local MySQL (on any laptop):**
  - In GUI: click **DB Settings**, enter your MySQL host/port/username/password, and click **Test & Save**.
  - In CLI: run `.\securefile.bat --db-setup`
- **Run Tests:**
  ```powershell
  .\gradlew.bat test
  ```
