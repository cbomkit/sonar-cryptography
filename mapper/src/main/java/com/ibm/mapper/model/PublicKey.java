/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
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
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public final class PublicKey extends Key {
    @Nullable private final byte[] publicKeyContent;
    @Nullable private final String identity;

    public PublicKey(@Nonnull PublicKeyEncryption publicKeyEncryption) {
        this(publicKeyEncryption.getDetectionContext(), null, publicKeyEncryption);
    }

    public PublicKey(@Nonnull Signature signature) {
        this(signature.getDetectionContext(), null, signature);
    }

    public PublicKey(@Nonnull KeyAgreement keyAgreement) {
        this(keyAgreement.getDetectionContext(), null, keyAgreement);
    }

    public PublicKey(@Nonnull Key key) {
        super(key, key.detectionLocation, PublicKey.class);
        if (key instanceof PublicKey publicKey) {
            this.publicKeyContent = publicKey.getPublicKeyContent().orElse(null);
            this.identity = publicKey.identity;
        } else {
            this.publicKeyContent = null;
            this.identity = null;
        }
    }

    public PublicKey(@Nonnull DetectionLocation detectionLocation, @Nullable String keyFormat) {
        this(detectionLocation, keyFormat, null);
    }

    public PublicKey(
            @Nonnull DetectionLocation detectionLocation,
            @Nullable String keyFormat,
            @Nullable IAlgorithm algorithm) {
        this(detectionLocation, keyFormat, algorithm, null);
    }

    /**
     * @param publicKeyContent the bytes to report. When {@code keyFormat} is DER, supply the
     *     complete DER-encoded SubjectPublicKeyInfo so the fingerprint is comparable across scans.
     */
    public PublicKey(
            @Nonnull DetectionLocation detectionLocation,
            @Nullable String keyFormat,
            @Nullable IAlgorithm algorithm,
            @Nullable byte[] publicKeyContent) {
        this(detectionLocation, keyFormat, algorithm, publicKeyContent, null);
    }

    /**
     * @param publicKeyContent the bytes to report, e.g. the complete DER SubjectPublicKeyInfo
     * @param identity caller-supplied identifier, e.g. the SHA-256 of the DER SubjectPublicKeyInfo.
     *     Equal identifiers share one {@code public-key@id:<identity>} component across files and
     *     certificates. A null or blank identifier keeps UUID-based grouping.
     */
    public PublicKey(
            @Nonnull DetectionLocation detectionLocation,
            @Nullable String keyFormat,
            @Nullable IAlgorithm algorithm,
            @Nullable byte[] publicKeyContent,
            @Nullable String identity) {
        super(detectionLocation, keyFormat, algorithm, PublicKey.class);
        this.identity = identity == null || identity.isBlank() ? null : identity;
        if (publicKeyContent == null) {
            this.publicKeyContent = null;
        } else {
            this.publicKeyContent = publicKeyContent.clone();
        }
    }

    @Nonnull
    public Optional<String> getIdentity() {
        return Optional.ofNullable(identity);
    }

    @Nonnull
    public Optional<byte[]> getPublicKeyContent() {
        if (publicKeyContent == null) {
            return Optional.empty();
        }
        return Optional.of(publicKeyContent.clone());
    }

    /** Only fingerprint DER SubjectPublicKeyInfo, never a transport or vendor representation. */
    @Nonnull
    public Optional<Sha256Fingerprint> getFingerprint() {
        if (publicKeyContent == null
                || publicKeyContent.length == 0
                || getKeyFormat().filter("DER"::equalsIgnoreCase).isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(Sha256Fingerprint.of(publicKeyContent));
    }

    @Override
    public boolean equals(Object object) {
        return object instanceof PublicKey publicKey
                && super.equals(object)
                && Objects.equals(identity, publicKey.identity)
                && Arrays.equals(publicKeyContent, publicKey.publicKeyContent);
    }

    @Override
    public int hashCode() {
        return Objects.hash(super.hashCode(), identity, Arrays.hashCode(publicKeyContent));
    }
}
