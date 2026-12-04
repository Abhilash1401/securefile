package com.securefile.model;

import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Objects;

/**
 * Immutable-style request object encapsulating all parameters for a cryptographic
 * file operation. Sensitive material ({@code passphrase}, {@code rawKey}) is stored
 * in mutable arrays so callers can wipe them immediately after use via {@link #wipeSecrets()}.
 */
public final class CryptoRequest {

    public enum Mode {
        ENCRYPT,
        DECRYPT
    }

    public enum Algorithm {
        AES_GCM("AES-256-GCM"),
        RSA_HYBRID("RSA-2048 + AES-256-GCM Hybrid");

        private final String displayName;

        Algorithm(String displayName) {
            this.displayName = displayName;
        }

        public String getDisplayName() {
            return displayName;
        }
    }

    private final Mode mode;
    private final Algorithm algorithm;
    private final Path inputPath;
    private final Path outputPath;
    private char[] passphrase;
    private byte[] rawKey;
    private final PublicKey rsaPublicKey;
    private final PrivateKey rsaPrivateKey;
    private final boolean overwrite;

    private CryptoRequest(Builder builder) {
        this.mode = Objects.requireNonNull(builder.mode, "mode must not be null");
        this.algorithm = Objects.requireNonNull(builder.algorithm, "algorithm must not be null");
        this.inputPath = builder.inputPath;
        this.outputPath = builder.outputPath;
        this.passphrase = builder.passphrase != null ? builder.passphrase.clone() : null;
        this.rawKey = builder.rawKey != null ? builder.rawKey.clone() : null;
        this.rsaPublicKey = builder.rsaPublicKey;
        this.rsaPrivateKey = builder.rsaPrivateKey;
        this.overwrite = builder.overwrite;
    }

    public Mode getMode() {
        return mode;
    }

    public Algorithm getAlgorithm() {
        return algorithm;
    }

    public Path getInputPath() {
        return inputPath;
    }

    public Path getOutputPath() {
        return outputPath;
    }

    /**
     * Returns the passphrase character array. Callers must not retain references
     * beyond the scope of the operation.
     */
    public char[] getPassphrase() {
        return passphrase;
    }

    /**
     * Returns the raw symmetric key bytes, if provided.
     */
    public byte[] getRawKey() {
        return rawKey;
    }

    public PublicKey getRsaPublicKey() {
        return rsaPublicKey;
    }

    public PrivateKey getRsaPrivateKey() {
        return rsaPrivateKey;
    }

    public boolean isOverwrite() {
        return overwrite;
    }

    /**
     * Overwrites sensitive passphrase and raw key arrays in memory.
     */
    public void wipeSecrets() {
        if (passphrase != null) {
            Arrays.fill(passphrase, '\0');
            passphrase = null;
        }
        if (rawKey != null) {
            Arrays.fill(rawKey, (byte) 0);
            rawKey = null;
        }
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private Mode mode;
        private Algorithm algorithm;
        private Path inputPath;
        private Path outputPath;
        private char[] passphrase;
        private byte[] rawKey;
        private PublicKey rsaPublicKey;
        private PrivateKey rsaPrivateKey;
        private boolean overwrite;

        public Builder mode(Mode mode) {
            this.mode = mode;
            return this;
        }

        public Builder algorithm(Algorithm algorithm) {
            this.algorithm = algorithm;
            return this;
        }

        public Builder inputPath(Path inputPath) {
            this.inputPath = inputPath;
            return this;
        }

        public Builder outputPath(Path outputPath) {
            this.outputPath = outputPath;
            return this;
        }

        public Builder passphrase(char[] passphrase) {
            this.passphrase = passphrase;
            return this;
        }

        public Builder rawKey(byte[] rawKey) {
            this.rawKey = rawKey;
            return this;
        }

        public Builder rsaPublicKey(PublicKey rsaPublicKey) {
            this.rsaPublicKey = rsaPublicKey;
            return this;
        }

        public Builder rsaPrivateKey(PrivateKey rsaPrivateKey) {
            this.rsaPrivateKey = rsaPrivateKey;
            return this;
        }

        public Builder overwrite(boolean overwrite) {
            this.overwrite = overwrite;
            return this;
        }

        public CryptoRequest build() {
            return new CryptoRequest(this);
        }
    }
}
