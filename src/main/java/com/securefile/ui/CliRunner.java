package com.securefile.ui;

import com.securefile.audit.AuditEvent;
import com.securefile.audit.AuditRepository;
import com.securefile.crypto.CryptoEngineFactory;
import com.securefile.crypto.CryptoStrategy;
import com.securefile.db.DatabaseManager;
import com.securefile.db.DbConfig;
import com.securefile.model.CryptoRequest;
import com.securefile.model.OperationResult;
import com.securefile.security.AccessValidator;
import com.securefile.security.KeyManager;

import javax.crypto.AEADBadTagException;
import javax.crypto.BadPaddingException;
import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;

/**
 * Interactive and flag-driven command-line runner for SecureFile.
 */
public final class CliRunner {

    private final AccessValidator accessValidator;
    private final DatabaseManager databaseManager;
    private final AuditRepository auditRepository;

    public CliRunner() {
        this.accessValidator = new AccessValidator();
        this.databaseManager = new DatabaseManager();
        this.databaseManager.initialize();
        this.auditRepository = new AuditRepository(AuditRepository.DEFAULT_LOG_PATH, this.databaseManager);
    }

    public CliRunner(AccessValidator accessValidator, AuditRepository auditRepository) {
        this.accessValidator = accessValidator;
        this.databaseManager = null;
        this.auditRepository = auditRepository;
    }

    /**
     * Executes CLI mode with the supplied arguments.
     *
     * @return process exit code (0 = success, 1 = failure/access denied)
     */
    public int run(String[] args) {
        if (hasFlag(args, "--help") || hasFlag(args, "-h")) {
            printUsage();
            return 0;
        }

        if (hasFlag(args, "--cli") || hasFlag(args, "-c")) {
            return runInteractive();
        }

        if (hasFlag(args, "--db-setup")) {
            return runDbSetup();
        }

        String genRsaDir = getArgValue(args, "--gen-rsa");
        if (genRsaDir != null) {
            return generateRsaKeys(Path.of(genRsaDir));
        }

        return runFromFlags(args);
    }

    private int runFromFlags(String[] args) {
        CryptoRequest.Mode mode = null;
        if (hasFlag(args, "--encrypt") || hasFlag(args, "-e")) {
            mode = CryptoRequest.Mode.ENCRYPT;
        } else if (hasFlag(args, "--decrypt") || hasFlag(args, "-d")) {
            mode = CryptoRequest.Mode.DECRYPT;
        }

        if (mode == null) {
            System.err.println("Error: Specify --encrypt, --decrypt, --cli, --gen-rsa <dir>, or --help.");
            printUsage();
            return 1;
        }

        String algStr = getArgValue(args, "--alg");
        CryptoRequest.Algorithm algorithm = parseAlgorithm(algStr != null ? algStr : "aes");
        String inStr = getArgValue(args, "--in");
        String outStr = getArgValue(args, "--out");
        boolean overwrite = hasFlag(args, "--overwrite");

        if (inStr == null || outStr == null) {
            System.err.println("Error: Both --in <path> and --out <path> are required.");
            return 1;
        }

        char[] passphrase = null;
        String passArg = getArgValue(args, "--pass");
        if (passArg != null) {
            passphrase = passArg.toCharArray();
        } else if (algorithm == CryptoRequest.Algorithm.AES_GCM) {
            passphrase = promptPassphrase("Enter passphrase: ");
        }

        String pubPath = getArgValue(args, "--pub");
        String privPath = getArgValue(args, "--priv");

        return executeOperation(mode, algorithm, Path.of(inStr), Path.of(outStr),
                passphrase, pubPath, privPath, overwrite);
    }

    private int runInteractive() {
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
        System.out.println("=== SecureFile Interactive CLI ===");
        while (true) {
            if (accessValidator.isLocked()) {
                System.err.println("ACCESS DENIED / LOCKED after "
                        + accessValidator.getFailedAttempts() + " failed attempts.");
                System.out.print("Type 'unlock' to reset session or 'exit' to quit: ");
                try {
                    String cmd = reader.readLine();
                    if (cmd != null && cmd.trim().equalsIgnoreCase("unlock")) {
                        accessValidator.unlock();
                        System.out.println("Session unlocked.");
                    } else {
                        return 1;
                    }
                } catch (IOException e) {
                    return 1;
                }
            }

            try {
                System.out.print("Mode [1=ENCRYPT, 2=DECRYPT, 3=GEN-RSA, Q=QUIT]: ");
                String choice = reader.readLine();
                if (choice == null || choice.trim().equalsIgnoreCase("Q")) {
                    return 0;
                }
                choice = choice.trim();
                if ("3".equals(choice)) {
                    System.out.print("Directory for RSA-2048 key pair: ");
                    String dir = reader.readLine();
                    if (dir != null && !dir.isBlank()) {
                        generateRsaKeys(Path.of(dir.trim()));
                    }
                    continue;
                }

                CryptoRequest.Mode mode = "2".equals(choice)
                        ? CryptoRequest.Mode.DECRYPT
                        : CryptoRequest.Mode.ENCRYPT;

                System.out.print("Algorithm [1=AES-256-GCM, 2=RSA-HYBRID]: ");
                String algChoice = reader.readLine();
                CryptoRequest.Algorithm algorithm = "2".equals(algChoice != null ? algChoice.trim() : "")
                        ? CryptoRequest.Algorithm.RSA_HYBRID
                        : CryptoRequest.Algorithm.AES_GCM;

                System.out.print("Input file path: ");
                String inStr = reader.readLine();
                System.out.print("Output file path: ");
                String outStr = reader.readLine();
                System.out.print("Overwrite output if it exists? [y/N]: ");
                String owStr = reader.readLine();
                boolean overwrite = owStr != null && owStr.trim().equalsIgnoreCase("y");

                char[] passphrase = null;
                String pubPath = null;
                String privPath = null;
                if (algorithm == CryptoRequest.Algorithm.AES_GCM) {
                    passphrase = promptPassphrase("Passphrase: ");
                } else if (mode == CryptoRequest.Mode.ENCRYPT) {
                    System.out.print("RSA Public Key PEM path: ");
                    pubPath = reader.readLine();
                } else {
                    System.out.print("RSA Private Key PEM path: ");
                    privPath = reader.readLine();
                }

                int code = executeOperation(
                        mode,
                        algorithm,
                        Path.of(inStr != null ? inStr.trim() : ""),
                        Path.of(outStr != null ? outStr.trim() : ""),
                        passphrase,
                        pubPath != null ? pubPath.trim() : null,
                        privPath != null ? privPath.trim() : null,
                        overwrite
                );

                if (code == 0) {
                    System.out.print("Perform another operation? [y/N]: ");
                    String again = reader.readLine();
                    if (again == null || !again.trim().equalsIgnoreCase("y")) {
                        return 0;
                    }
                } else {
                    System.out.print("Operation failed. Retry? [Y/n]: ");
                    String retry = reader.readLine();
                    if (retry != null && retry.trim().equalsIgnoreCase("n")) {
                        return 1;
                    }
                }
            } catch (IOException e) {
                System.err.println("I/O error in CLI: " + e.getMessage());
                return 1;
            }
        }
    }

    private int executeOperation(
            CryptoRequest.Mode mode,
            CryptoRequest.Algorithm algorithm,
            Path inputPath,
            Path outputPath,
            char[] passphrase,
            String pubPath,
            String privPath,
            boolean overwrite) {

        CryptoRequest request = null;
        try {
            PublicKey pub = null;
            PrivateKey priv = null;
            if (algorithm == CryptoRequest.Algorithm.RSA_HYBRID) {
                if (mode == CryptoRequest.Mode.ENCRYPT && pubPath != null && !pubPath.isEmpty()) {
                    pub = KeyManager.loadPublicKey(Path.of(pubPath));
                } else if (mode == CryptoRequest.Mode.DECRYPT && privPath != null && !privPath.isEmpty()) {
                    priv = KeyManager.loadPrivateKey(Path.of(privPath));
                }
            }

            request = CryptoRequest.builder()
                    .mode(mode)
                    .algorithm(algorithm)
                    .inputPath(inputPath)
                    .outputPath(outputPath)
                    .passphrase(passphrase)
                    .rsaPublicKey(pub)
                    .rsaPrivateKey(priv)
                    .overwrite(overwrite)
                    .build();

            accessValidator.validateAll(request);
            CryptoStrategy strategy = CryptoEngineFactory.getStrategy(algorithm);
            OperationResult result = strategy.execute(request);
            accessValidator.recordAuthSuccess();

            auditRepository.record(AuditEvent.success(
                    mode, algorithm, inputPath, outputPath, result.getSha256Hex(), result.getMessage()
            ));

            System.out.println("SUCCESS: " + result.getMessage());
            System.out.println("  Output:  " + result.getOutputPath());
            System.out.println("  SHA-256: " + result.getSha256Hex());
            System.out.println("  Time:    " + result.getDurationMs() + " ms");
            return 0;
        } catch (Exception ex) {
            if (isAuthFailure(ex)) {
                accessValidator.recordAuthFailure();
            }
            try {
                auditRepository.record(AuditEvent.failure(
                        mode, algorithm, inputPath, outputPath, ex.getMessage()
                ));
            } catch (IOException ignored) {
                // Best-effort audit logging
            }
            System.err.println("FAILURE: " + ex.getMessage());
            return 1;
        } finally {
            if (passphrase != null) {
                Arrays.fill(passphrase, '\0');
            }
            if (request != null) {
                request.wipeSecrets();
            }
        }
    }

    private int runDbSetup() {
        if (databaseManager == null) {
            return 1;
        }
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
        try {
            DbConfig cur = databaseManager.getConfig();
            System.out.println("=== SecureFile Local MySQL Setup ===");
            System.out.print("Host [" + cur.getHost() + "]: ");
            String host = reader.readLine();
            System.out.print("Port [" + cur.getPort() + "]: ");
            String portStr = reader.readLine();
            System.out.print("Database [" + cur.getDatabase() + "]: ");
            String db = reader.readLine();
            System.out.print("Username [" + cur.getUsername() + "]: ");
            String user = reader.readLine();
            char[] pass = promptPassphrase("Password: ");

            int port = cur.getPort();
            if (portStr != null && !portStr.isBlank()) {
                port = Integer.parseInt(portStr.trim());
            }
            DbConfig next = new DbConfig(
                    true,
                    (host == null || host.isBlank()) ? cur.getHost() : host.trim(),
                    port,
                    (db == null || db.isBlank()) ? cur.getDatabase() : db.trim(),
                    (user == null || user.isBlank()) ? cur.getUsername() : user.trim(),
                    pass
            );
            Arrays.fill(pass, '\0');

            boolean ok = databaseManager.configureAndConnect(next, true);
            if (ok) {
                System.out.println("SUCCESS: Connected to MySQL and saved to " + databaseManager.getConfigPath());
                return 0;
            }
            System.err.println("WARNING: Could not connect to MySQL: " + databaseManager.getLastError());
            return 1;
        } catch (Exception e) {
            System.err.println("DB setup error: " + e.getMessage());
            return 1;
        }
    }

    private int generateRsaKeys(Path dir) {
        try {
            KeyPair kp = KeyManager.generateRsaKeyPair();
            Path pubPath = dir.resolve("securefile_public.pem");
            Path privPath = dir.resolve("securefile_private.pem");
            KeyManager.savePublicKey(kp.getPublic(), pubPath);
            KeyManager.savePrivateKey(kp.getPrivate(), privPath);
            System.out.println("Generated RSA-2048 key pair:");
            System.out.println("  Public:  " + pubPath.toAbsolutePath());
            System.out.println("  Private: " + privPath.toAbsolutePath());
            return 0;
        } catch (Exception ex) {
            System.err.println("Failed to generate RSA key pair: " + ex.getMessage());
            return 1;
        }
    }

    private static char[] promptPassphrase(String prompt) {
        Console console = System.console();
        if (console != null) {
            char[] chars = console.readPassword("%s", prompt);
            return chars != null ? chars : new char[0];
        }
        System.out.print(prompt);
        System.out.flush();
        try {
            BufferedReader br = new BufferedReader(new InputStreamReader(System.in));
            String line = br.readLine();
            return line != null ? line.toCharArray() : new char[0];
        } catch (IOException e) {
            return new char[0];
        }
    }

    private static CryptoRequest.Algorithm parseAlgorithm(String alg) {
        if ("rsa".equalsIgnoreCase(alg) || "rsa-hybrid".equalsIgnoreCase(alg)) {
            return CryptoRequest.Algorithm.RSA_HYBRID;
        }
        return CryptoRequest.Algorithm.AES_GCM;
    }

    private static boolean hasFlag(String[] args, String flag) {
        for (String arg : args) {
            if (flag.equalsIgnoreCase(arg)) {
                return true;
            }
        }
        return false;
    }

    private static String getArgValue(String[] args, String flag) {
        for (int i = 0; i < args.length - 1; i++) {
            if (flag.equalsIgnoreCase(args[i])) {
                return args[i + 1];
            }
        }
        return null;
    }

    private static boolean isAuthFailure(Throwable ex) {
        Throwable cur = ex;
        while (cur != null) {
            if (cur instanceof AEADBadTagException || cur instanceof BadPaddingException) {
                return true;
            }
            cur = cur.getCause();
        }
        return false;
    }

    private static void printUsage() {
        System.out.println("SecureFile — Java File Encryption and Decryption Utility");
        System.out.println("Usage:");
        System.out.println("  (no args)                                   Launch Swing Desktop GUI");
        System.out.println("  --cli | -c                                  Launch Interactive CLI");
        System.out.println("  --db-setup                                  Configure local MySQL for this laptop");
        System.out.println("  --gen-rsa <dir>                             Generate RSA-2048 PEM key pair");
        System.out.println("  --encrypt|--decrypt --alg aes|rsa --in <file> --out <file> [options]");
        System.out.println("Options:");
        System.out.println("  --pass <passphrase>                         Passphrase for AES-GCM (prompts if omitted)");
        System.out.println("  --pub <public.pem>                          RSA public key for RSA-Hybrid encrypt");
        System.out.println("  --priv <private.pem>                        RSA private key for RSA-Hybrid decrypt");
        System.out.println("  --overwrite                                 Allow overwriting existing output file");
    }
}
