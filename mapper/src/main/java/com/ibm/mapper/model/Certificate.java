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
import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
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
    @Nullable private final Instant notValidBefore;
    @Nullable private final Instant notValidAfter;
    @Nullable private final String certificateFormat;
    @Nonnull private final CertificateMetadata metadata;
    @Nonnull private final Map<Class<? extends INode>, INode> children = new HashMap<>();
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
                detectionLocation,
                identity,
                subjectName,
                issuerName,
                notValidBefore,
                notValidAfter,
                certificateFormat,
                subjectPublicKey,
                signatureAlgorithm,
                CertificateMetadata.EMPTY);
    }

    /** A certificate with additional decoded fields, independent of its grouping identity. */
    public Certificate(
            @Nonnull DetectionLocation detectionLocation,
            @Nullable String identity,
            @Nullable String subjectName,
            @Nullable String issuerName,
            @Nullable Instant notValidBefore,
            @Nullable Instant notValidAfter,
            @Nullable String certificateFormat,
            @Nullable PublicKey subjectPublicKey,
            @Nullable Algorithm signatureAlgorithm,
            @Nonnull CertificateMetadata metadata) {
        // Preserve decoded metadata independently of either algorithm family.
        this.uuid = UUID.randomUUID();
        this.detectionLocation = Objects.requireNonNull(detectionLocation, "detectionLocation");
        this.identity = identity == null || identity.isBlank() ? null : identity;
        this.subjectName = subjectName;
        this.issuerName = issuerName;
        this.notValidBefore = notValidBefore;
        this.notValidAfter = notValidAfter;
        this.certificateFormat = certificateFormat;
        this.metadata = Objects.requireNonNull(metadata, "metadata");

        // Keep both relationships in the node tree so normal copying and traversal retain them.
        if (subjectPublicKey != null) {
            put(subjectPublicKey);
        }
        if (signatureAlgorithm != null) {
            if (!isSignatureAlgorithm(signatureAlgorithm)) {
                throw new IllegalArgumentException("The issuer algorithm must be a signature");
            }
            put(signatureAlgorithm);
        }
    }

    private Certificate(@Nonnull Certificate certificate) {
        // Copies describe the same certificate occurrence and retain its output identity.
        this.uuid = certificate.uuid;
        this.detectionLocation = certificate.detectionLocation;
        this.identity = certificate.identity;
        this.subjectName = certificate.subjectName;
        this.issuerName = certificate.issuerName;
        this.notValidBefore = certificate.notValidBefore;
        this.notValidAfter = certificate.notValidAfter;
        this.certificateFormat = certificate.certificateFormat;
        this.metadata = certificate.metadata;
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
    public Optional<String> getCertificateFormat() {
        return Optional.ofNullable(certificateFormat);
    }

    @Nonnull
    public CertificateMetadata getMetadata() {
        return metadata;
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
}
