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

import java.util.Objects;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * The algorithm that protects a key, kept apart from the key's own algorithm.
 *
 * <p>For a named scheme such as PBES2, the scheme itself owns its KDF and cipher. For formats such
 * as OpenSSH that name the cipher and KDF separately, use {@link #withKdf}. The cipher is the key's
 * {@code securedBy.algorithmRef} and the KDF is a dependency of the key.
 *
 * <p>Both algorithms are children of this node so that copying and enrichment reach them. The
 * mechanism, such as {@code "Software"} or {@code "HSM"}, is reported only when supplied.
 */
public final class SecuredBy extends Property {
    @Nullable private final String mechanism;
    // Only a KDF explicitly paired with the protecting algorithm has a separate role.
    @Nullable private final Class<? extends INode> kdfKind;

    public SecuredBy(@Nonnull Algorithm algorithm) {
        this(algorithm, null);
    }

    public SecuredBy(@Nonnull Algorithm algorithm, @Nullable String mechanism) {
        this(algorithm, mechanism, null);
    }

    public SecuredBy(
            @Nonnull Algorithm algorithm,
            @Nullable String mechanism,
            @Nullable KeyDerivationFunction kdf) {
        super(SecuredBy.class, algorithm.getDetectionContext());
        if (mechanism != null && mechanism.isBlank()) {
            throw new IllegalArgumentException("A supplied mechanism must be nonblank");
        }
        this.mechanism = mechanism;
        this.kdfKind = kdf == null ? null : kdf.getKind();
        if (algorithm.getKind() == kdfKind) {
            throw new IllegalArgumentException(
                    "The protecting algorithm and KDF must have distinct kinds");
        }
        put(algorithm);
        if (kdf != null) {
            put(kdf);
        }
    }

    private SecuredBy(@Nonnull SecuredBy securedBy) {
        super(SecuredBy.class, securedBy.detectionLocation);
        this.mechanism = securedBy.mechanism;
        this.kdfKind = securedBy.kdfKind;
        securedBy.children.values().forEach(child -> put(child.deepCopy()));
    }

    /** A cipher and its separately reported KDF, e.g. OpenSSH's AES-256-CTR and bcrypt_pbkdf. */
    @Nonnull
    public static SecuredBy withKdf(@Nonnull Algorithm cipher, @Nonnull KeyDerivationFunction kdf) {
        return new SecuredBy(cipher, null, kdf);
    }

    private boolean isProtectingAlgorithm(@Nonnull INode child) {
        return child instanceof Algorithm && child.getKind() != kdfKind;
    }

    @Nonnull
    public Optional<Algorithm> getAlgorithm() {
        return children.values().stream()
                .filter(this::isProtectingAlgorithm)
                .map(Algorithm.class::cast)
                .findFirst();
    }

    @Nonnull
    public Optional<KeyDerivationFunction> getKdf() {
        return Optional.ofNullable(kdfKind)
                .flatMap(this::hasChildOfType)
                .filter(KeyDerivationFunction.class::isInstance)
                .map(KeyDerivationFunction.class::cast);
    }

    @Nonnull
    public Optional<String> getMechanism() {
        return Optional.ofNullable(mechanism);
    }

    @Override
    public void put(@Nonnull INode child) {
        // Enrichment may change the cipher's kind. Replace only the cipher, preserving the KDF.
        if (isProtectingAlgorithm(child)) {
            children.values().removeIf(this::isProtectingAlgorithm);
        }
        super.put(child);
    }

    @Nonnull
    @Override
    public String asString() {
        return getAlgorithm().map(INode::asString).orElse("unknown");
    }

    @Nonnull
    @Override
    public SecuredBy deepCopy() {
        return new SecuredBy(this);
    }

    @Override
    public boolean equals(Object object) {
        return object instanceof SecuredBy other
                && super.equals(other)
                && Objects.equals(mechanism, other.mechanism)
                && Objects.equals(getAlgorithm(), other.getAlgorithm())
                && Objects.equals(getKdf(), other.getKdf());
    }

    @Override
    public int hashCode() {
        // Enrichment can replace the algorithms while the node is in a hash set.
        return Objects.hash(super.hashCode(), mechanism);
    }
}
