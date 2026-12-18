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

import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Decoded X.509 extensions. A missing extension is represented by null or an empty collection,
 * never by a default value such as CA:FALSE.
 *
 * @param extendedKeyUsage individual purpose names or OIDs, e.g. {@code serverAuth}
 * @param subjectAlternativeNames individual names as listed, e.g. {@code DNS:example.org}
 * @param subjectKeyIdentifier the identifier octets in hexadecimal, without separators
 * @param authorityKeyIdentifier the authority's key identifier in the same form
 * @param additionalExtensions other extensions keyed by name or OID in detection order
 */
public record CertificateExtensions(
        @Nullable BasicConstraints basicConstraints,
        @Nonnull Set<KeyUsage> keyUsage,
        @Nonnull List<String> extendedKeyUsage,
        @Nonnull List<String> subjectAlternativeNames,
        @Nullable String subjectKeyIdentifier,
        @Nullable String authorityKeyIdentifier,
        @Nonnull Map<String, String> additionalExtensions) {

    private static final Set<String> TYPED_NAMES =
            Set.of(
                    "basicConstraints",
                    "keyUsage",
                    "extendedKeyUsage",
                    "subjectAlternativeName",
                    "subjectKeyIdentifier",
                    "authorityKeyIdentifier");
    public static final CertificateExtensions EMPTY = builder().build();

    public CertificateExtensions {
        keyUsage = Set.copyOf(keyUsage);
        extendedKeyUsage = List.copyOf(extendedKeyUsage);
        subjectAlternativeNames = List.copyOf(subjectAlternativeNames);
        subjectKeyIdentifier = identifier(subjectKeyIdentifier);
        authorityKeyIdentifier = identifier(authorityKeyIdentifier);
        additionalExtensions =
                Collections.unmodifiableMap(new LinkedHashMap<>(additionalExtensions));
        for (String name : additionalExtensions.keySet()) {
            if (name.isBlank() || !name.equals(name.strip())) {
                throw new IllegalArgumentException(
                        "Expected an extension name or OID without surrounding whitespace");
            }
            if (TYPED_NAMES.contains(name)) {
                throw new IllegalArgumentException("Use the typed field for " + name);
            }
        }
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

    @Nonnull
    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        @Nullable private BasicConstraints basicConstraints;
        @Nonnull private Set<KeyUsage> keyUsage = Set.of();
        @Nonnull private List<String> extendedKeyUsage = List.of();
        @Nonnull private List<String> subjectAlternativeNames = List.of();
        @Nullable private String subjectKeyIdentifier;
        @Nullable private String authorityKeyIdentifier;
        @Nonnull private final Map<String, String> additionalExtensions = new LinkedHashMap<>();

        private Builder() {}

        @Nonnull
        public Builder basicConstraints(@Nullable BasicConstraints basicConstraints) {
            this.basicConstraints = basicConstraints;
            return this;
        }

        @Nonnull
        public Builder keyUsage(@Nonnull Set<KeyUsage> keyUsage) {
            this.keyUsage = keyUsage;
            return this;
        }

        @Nonnull
        public Builder extendedKeyUsage(@Nonnull List<String> extendedKeyUsage) {
            this.extendedKeyUsage = extendedKeyUsage;
            return this;
        }

        @Nonnull
        public Builder subjectAlternativeNames(@Nonnull List<String> subjectAlternativeNames) {
            this.subjectAlternativeNames = subjectAlternativeNames;
            return this;
        }

        @Nonnull
        public Builder subjectKeyIdentifier(@Nullable String subjectKeyIdentifier) {
            this.subjectKeyIdentifier = subjectKeyIdentifier;
            return this;
        }

        @Nonnull
        public Builder authorityKeyIdentifier(@Nullable String authorityKeyIdentifier) {
            this.authorityKeyIdentifier = authorityKeyIdentifier;
            return this;
        }

        /**
         * Add an extension without a typed field by name or dotted OID. For a custom extension
         * whose presence alone is known, supply a null value.
         */
        @Nonnull
        public Builder addExtension(@Nonnull String name, @Nullable String value) {
            if (additionalExtensions.containsKey(name)
                    && !Objects.equals(additionalExtensions.get(name), value)) {
                throw new IllegalArgumentException("Conflicting values for extension " + name);
            }
            additionalExtensions.put(name, value);
            return this;
        }

        @Nonnull
        public CertificateExtensions build() {
            return new CertificateExtensions(
                    basicConstraints,
                    keyUsage,
                    extendedKeyUsage,
                    subjectAlternativeNames,
                    subjectKeyIdentifier,
                    authorityKeyIdentifier,
                    additionalExtensions);
        }
    }
}
