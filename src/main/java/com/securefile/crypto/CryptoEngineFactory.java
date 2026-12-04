package com.securefile.crypto;

import com.securefile.model.CryptoRequest;

/**
 * Factory resolving the {@link CryptoStrategy} implementation for a given algorithm.
 */
public final class CryptoEngineFactory {

    private CryptoEngineFactory() {
    }

    public static CryptoStrategy getStrategy(CryptoRequest.Algorithm algorithm) {
        if (algorithm == null) {
            throw new IllegalArgumentException("Algorithm must not be null");
        }
        return switch (algorithm) {
            case AES_GCM -> new AesGcmStrategy();
            case RSA_HYBRID -> new RsaHybridStrategy();
        };
    }
}
