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

import com.ibm.mapper.utils.DetectionLocation;
import java.math.BigInteger;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Decoded X.509 metadata and its independently supplied subject key and issuer signature algorithm.
 *
 * <p>Callers decode the certificate; this node neither parses certificate bytes nor assigns BOM
 * references. The subject key carries its own algorithm, which can differ from the issuer's.
 */
public final class Certificate implements IAsset {
    @Nonnull private final UUID uuid;
    @Nonnull private final DetectionLocation detectionLocation;
    @Nullable private final String identity;
    @Nullable private final String subjectName;
    @Nullable private final String issuerName;
    @Nullable private final BigInteger serialNumber;
    @Nullable private final Instant notValidBefore;
    @Nullable private final Instant notValidAfter;
    @Nullable private final Sha256Fingerprint fingerprint;
    @Nullable private final String certificateFormat;
    @Nullable private final String certificateFileExtension;
    @Nonnull private final CertificateExtensions extensions;
    @Nonnull private final Map<Class<? extends INode>, INode> children = new LinkedHashMap<>();
    @Nonnull private final Set<Certificate> issuers = new LinkedHashSet<>();

    /**
     * @param detectionLocation where this occurrence of the certificate was found
     * @param identity a caller-supplied identifier for the certificate, e.g. the SHA-256
     *     fingerprint of its DER encoding. Equal identifiers group occurrences in the report and
     *     appear in the component name. A null or blank identifier leaves the occurrence identified
     *     by its UUID.
     */
    public Certificate(
            @Nonnull DetectionLocation detectionLocation,
            @Nullable String identity,
            @Nullable String subjectName,
            @Nullable String issuerName,
            @Nullable Instant notValidBefore,
            @Nullable Instant notValidAfter,
            @Nullable String certificateFormat,
            @Nullable PublicKey subjectPublicKey,
            @Nullable Algorithm signatureAlgorithm) {
        this(
                builder(detectionLocation)
                        .identity(identity)
                        .subjectName(subjectName)
                        .issuerName(issuerName)
                        .notValidBefore(notValidBefore)
                        .notValidAfter(notValidAfter)
                        .certificateFormat(certificateFormat)
                        .subjectPublicKey(subjectPublicKey)
                        .signatureAlgorithm(signatureAlgorithm));
    }

    private Certificate(@Nonnull Builder builder) {
        // Preserve decoded metadata independently of either algorithm family.
        this.uuid = UUID.randomUUID();
        this.detectionLocation = builder.detectionLocation;
        this.identity = builder.identity;
        this.subjectName = builder.subjectName;
        this.issuerName = builder.issuerName;
        this.serialNumber = builder.serialNumber;
        this.notValidBefore = builder.notValidBefore;
        this.notValidAfter = builder.notValidAfter;
        this.fingerprint = builder.fingerprint;
        this.certificateFormat = builder.certificateFormat;
        this.certificateFileExtension = builder.certificateFileExtension;
        this.extensions = builder.extensions;

        // Keep both relationships in the node tree so normal copying and traversal retain them.
        if (builder.subjectPublicKey != null) {
            put(builder.subjectPublicKey);
        }
        if (builder.signatureAlgorithm != null) {
            if (!isSignatureAlgorithm(builder.signatureAlgorithm)) {
                throw new IllegalArgumentException("The issuer algorithm must be a signature");
            }
            put(builder.signatureAlgorithm);
        }
    }

    private Certificate(@Nonnull Certificate certificate) {
        // Copies describe the same certificate occurrence and retain its output identity.
        this.uuid = certificate.uuid;
        this.detectionLocation = certificate.detectionLocation;
        this.identity = certificate.identity;
        this.subjectName = certificate.subjectName;
        this.issuerName = certificate.issuerName;
        this.serialNumber = certificate.serialNumber;
        this.notValidBefore = certificate.notValidBefore;
        this.notValidAfter = certificate.notValidAfter;
        this.fingerprint = certificate.fingerprint;
        this.certificateFormat = certificate.certificateFormat;
        this.certificateFileExtension = certificate.certificateFileExtension;
        this.extensions = certificate.extensions;
        this.issuers.addAll(certificate.issuers);

        // Copy both relationship subtrees without sharing their mutable child maps.
        for (INode child : certificate.children.values()) {
            put(child.deepCopy());
        }
    }

    @Nonnull
    public UUID getUuid() {
        return uuid;
    }

    @Nonnull
    public Optional<String> getIdentity() {
        return Optional.ofNullable(identity);
    }

    @Nonnull
    public Optional<String> getSubjectName() {
        return Optional.ofNullable(subjectName);
    }

    @Nonnull
    public Optional<String> getIssuerName() {
        return Optional.ofNullable(issuerName);
    }

    @Nonnull
    public Optional<BigInteger> getSerialNumber() {
        return Optional.ofNullable(serialNumber);
    }

    /**
     * Records an issuer identified by the caller without verifying the signature. A self-signed
     * root can refer to itself and cross-signed certificates can refer to each other. The report
     * resolves each reference by supplied identity or, if absent, by occurrence UUID. It omits
     * issuers that were never added to the report.
     */
    public void addIssuer(@Nonnull Certificate issuer) {
        issuers.add(Objects.requireNonNull(issuer, "issuer"));
    }

    /** Issuer references in insertion order, separate from the children copied by traversal. */
    @Nonnull
    public Set<Certificate> getIssuers() {
        return Collections.unmodifiableSet(issuers);
    }

    @Nonnull
    public Optional<Instant> getNotValidBefore() {
        return Optional.ofNullable(notValidBefore);
    }

    @Nonnull
    public Optional<Instant> getNotValidAfter() {
        return Optional.ofNullable(notValidAfter);
    }

    @Nonnull
    public Optional<Sha256Fingerprint> getFingerprint() {
        return Optional.ofNullable(fingerprint);
    }

    @Nonnull
    public Optional<String> getCertificateFormat() {
        return Optional.ofNullable(certificateFormat);
    }

    @Nonnull
    public Optional<String> getCertificateFileExtension() {
        return Optional.ofNullable(certificateFileExtension);
    }

    @Nonnull
    public CertificateExtensions getExtensions() {
        return extensions;
    }

    @Nonnull
    public Optional<PublicKey> getSubjectPublicKey() {
        return Optional.ofNullable(children.get(PublicKey.class)).map(PublicKey.class::cast);
    }

    @Nonnull
    public Optional<Algorithm> getSignatureAlgorithm() {
        return children.values().stream()
                .filter(Certificate::isSignatureAlgorithm)
                .map(Algorithm.class::cast)
                .findFirst();
    }

    private static boolean isSignatureAlgorithm(@Nonnull INode child) {
        // RSA implements Signature even when its selected kind is public-key encryption.
        return child instanceof Algorithm && Signature.class.isAssignableFrom(child.getKind());
    }

    /** A certificate passed here is an {@linkplain #addIssuer issuer reference}, not a child. */
    @Override
    public void put(@Nonnull INode child) {
        if (child instanceof Certificate issuer) {
            addIssuer(issuer);
            return;
        }
        // A certificate has one issuer signature, even when its replacement has a different kind.
        if (isSignatureAlgorithm(child)) {
            children.values().removeIf(Certificate::isSignatureAlgorithm);
        }
        children.put(child.getKind(), child);
    }

    @Override
    public boolean hasChildren() {
        return !children.isEmpty();
    }

    @Nonnull
    @Override
    public Map<Class<? extends INode>, INode> getChildren() {
        return children;
    }

    @Nonnull
    @Override
    public Class<? extends INode> getKind() {
        return Certificate.class;
    }

    @Override
    public boolean is(@Nonnull Class<? extends INode> type) {
        return getKind().equals(type);
    }

    @Nonnull
    @Override
    public String asString() {
        return "certificate@" + uuid;
    }

    @Nonnull
    @Override
    public DetectionLocation getDetectionContext() {
        return detectionLocation;
    }

    @Nonnull
    @Override
    public NodeOrigin getOrigin() {
        return NodeOrigin.DETECTED;
    }

    @Nonnull
    @Override
    public Optional<INode> hasChildOfType(@Nonnull Class<? extends INode> nodeType) {
        return Optional.ofNullable(children.get(nodeType));
    }

    @Override
    public void removeChildOfType(@Nonnull Class<? extends INode> nodeType) {
        children.remove(nodeType);
    }

    @Nonnull
    @Override
    public Certificate deepCopy() {
        return new Certificate(this);
    }

    @Override
    public boolean equals(Object object) {
        return object instanceof Certificate certificate && uuid.equals(certificate.uuid);
    }

    @Override
    public int hashCode() {
        return uuid.hashCode();
    }

    /** Supply only the fields known to the decoder for this occurrence. */
    @Nonnull
    public static Builder builder(@Nonnull DetectionLocation detectionLocation) {
        return new Builder(detectionLocation);
    }

    public static final class Builder {
        @Nonnull private final DetectionLocation detectionLocation;
        @Nullable private String identity;
        @Nullable private String subjectName;
        @Nullable private String issuerName;
        @Nullable private BigInteger serialNumber;
        @Nullable private Instant notValidBefore;
        @Nullable private Instant notValidAfter;
        @Nullable private Sha256Fingerprint fingerprint;
        @Nullable private String certificateFormat;
        @Nullable private String certificateFileExtension;
        @Nullable private PublicKey subjectPublicKey;
        @Nullable private Algorithm signatureAlgorithm;
        @Nonnull private CertificateExtensions extensions = CertificateExtensions.EMPTY;

        private Builder(@Nonnull DetectionLocation detectionLocation) {
            this.detectionLocation = Objects.requireNonNull(detectionLocation, "detectionLocation");
        }

        /** Groups occurrences, for example by the hash of the entire DER certificate. */
        @Nonnull
        public Builder identity(@Nullable String identity) {
            this.identity = identity == null || identity.isBlank() ? null : identity;
            return this;
        }

        @Nonnull
        public Builder subjectName(@Nullable String subjectName) {
            this.subjectName = subjectName;
            return this;
        }

        @Nonnull
        public Builder issuerName(@Nullable String issuerName) {
            this.issuerName = issuerName;
            return this;
        }

        @Nonnull
        public Builder serialNumber(@Nullable BigInteger serialNumber) {
            this.serialNumber = serialNumber;
            return this;
        }

        @Nonnull
        public Builder notValidBefore(@Nullable Instant notValidBefore) {
            this.notValidBefore = notValidBefore;
            return this;
        }

        @Nonnull
        public Builder notValidAfter(@Nullable Instant notValidAfter) {
            this.notValidAfter = notValidAfter;
            return this;
        }

        /** SHA-256 of DER TBSCertificate, excluding the signature. */
        @Nonnull
        public Builder fingerprint(@Nullable Sha256Fingerprint fingerprint) {
            this.fingerprint = fingerprint;
            return this;
        }

        @Nonnull
        public Builder certificateFormat(@Nullable String certificateFormat) {
            this.certificateFormat = certificateFormat;
            return this;
        }

        /** The certificate file's suffix without the dot, if known. */
        @Nonnull
        public Builder certificateFileExtension(@Nullable String certificateFileExtension) {
            this.certificateFileExtension = certificateFileExtension;
            return this;
        }

        @Nonnull
        public Builder subjectPublicKey(@Nullable PublicKey subjectPublicKey) {
            this.subjectPublicKey = subjectPublicKey;
            return this;
        }

        @Nonnull
        public Builder signatureAlgorithm(@Nullable Algorithm signatureAlgorithm) {
            this.signatureAlgorithm = signatureAlgorithm;
            return this;
        }

        @Nonnull
        public Builder extensions(@Nonnull CertificateExtensions extensions) {
            this.extensions = Objects.requireNonNull(extensions, "extensions");
            return this;
        }

        /**
         * Builds one occurrence with a new UUID. The first certificate receives the supplied
         * subject key and signature algorithm and each later one its own copies, so no two
         * certificates share an instance.
         */
        @Nonnull
        public Certificate build() {
            final Certificate certificate = new Certificate(this);

            // The certificate owns the instances it received. Later builds start from copies.
            if (subjectPublicKey != null) {
                subjectPublicKey = (PublicKey) subjectPublicKey.deepCopy();
            }
            if (signatureAlgorithm != null) {
                signatureAlgorithm = (Algorithm) signatureAlgorithm.deepCopy();
            }
            return certificate;
        }
    }
}
