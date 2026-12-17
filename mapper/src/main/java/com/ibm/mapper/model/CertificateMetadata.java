/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2026 PQCA
 *
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to you under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.ibm.mapper.model;

import java.math.BigInteger;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Additional facts supplied by a certificate decoder. A missing extension is represented by null or
 * an empty collection, never by a default value such as CA:FALSE.
 *
 * @param fingerprint SHA-256 of the DER TBSCertificate, excluding the signature. The hash of the
 *     entire certificate can still be used separately as {@link Certificate#getIdentity()}.
 * @param certificateFileExtension the certificate file's suffix without the dot, if known. A
 *     container or source file containing a certificate need not be a certificate file.
 * @param extendedKeyUsage individual purpose names or OIDs, e.g. {@code serverAuth}
 * @param subjectAlternativeNames individual names as listed, e.g. {@code DNS:example.org}
 * @param subjectKeyIdentifier the identifier octets in hexadecimal, without separators
 * @param authorityKeyIdentifier the authority's key identifier in the same form
 */
public record CertificateMetadata(
        @Nullable BigInteger serialNumber,
        @Nullable Sha256Fingerprint fingerprint,
        @Nullable String certificateFileExtension,
        @Nullable BasicConstraints basicConstraints,
        @Nonnull Set<KeyUsage> keyUsage,
        @Nonnull List<String> extendedKeyUsage,
        @Nonnull List<String> subjectAlternativeNames,
        @Nullable String subjectKeyIdentifier,
        @Nullable String authorityKeyIdentifier) {

    public static final CertificateMetadata EMPTY =
            new CertificateMetadata(
                    null, null, null, null, Set.of(), List.of(), List.of(), null, null);

    public CertificateMetadata {
        keyUsage = Set.copyOf(keyUsage);
        extendedKeyUsage = List.copyOf(extendedKeyUsage);
        subjectAlternativeNames = List.copyOf(subjectAlternativeNames);
        subjectKeyIdentifier = identifier(subjectKeyIdentifier);
        authorityKeyIdentifier = identifier(authorityKeyIdentifier);
    }

    @Nullable private static String identifier(@Nullable String value) {
        if (value == null) {
            return null;
        }
        if (value.isEmpty()
                || value.length() % 2 != 0
                || !value.chars().allMatch(HexFormat::isHexDigit)) {
            throw new IllegalArgumentException("Expected a hexadecimal key identifier");
        }
        return value.toUpperCase(Locale.ROOT);
    }

    /** A stated basicConstraints extension. A null path length means no explicit limit. */
    public record BasicConstraints(boolean ca, @Nullable Integer pathLength) {
        public BasicConstraints {
            if (pathLength != null && (!ca || pathLength < 0)) {
                throw new IllegalArgumentException(
                        "A path length requires a CA and a nonnegative limit");
            }
        }
    }

    /** RFC 5280 keyUsage bits in order. */
    public enum KeyUsage {
        DIGITAL_SIGNATURE,
        NON_REPUDIATION,
        KEY_ENCIPHERMENT,
        DATA_ENCIPHERMENT,
        KEY_AGREEMENT,
        KEY_CERT_SIGN,
        CRL_SIGN,
        ENCIPHER_ONLY,
        DECIPHER_ONLY
    }
}
