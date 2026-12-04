package com.securefile.crypto;

import com.securefile.model.CryptoRequest;
import com.securefile.model.OperationResult;

import java.io.IOException;
import java.security.GeneralSecurityException;

/**
 * Strategy interface for file encryption and decryption algorithms.
 */
public interface CryptoStrategy {

    /**
     * Executes the requested cryptographic operation (encrypt or decrypt).
     *
     * @param request validated cryptographic request
     * @return operation result including output path, SHA-256 digest, and duration
     * @throws GeneralSecurityException if cryptographic initialization or authentication fails
     * @throws IOException              if stream I/O fails
     */
    OperationResult execute(CryptoRequest request) throws GeneralSecurityException, IOException;
}
