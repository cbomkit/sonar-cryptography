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
 * <p>Examples are the PBES2 scheme of a PKCS#8 {@code EncryptedPrivateKeyInfo}, the cipher of a
 * legacy PEM {@code DEK-Info} header, and the {@link com.ibm.mapper.model.algorithms.OpenSSHPBE}
 * scheme of an OpenSSH private-key container. Put this node under the protected {@link Key}. The
 * output then reports the algorithm as the key's {@code securedBy}, never as its {@code
 * algorithmRef}.
 *
 * <p>The protecting algorithm is this node's only algorithm child, so copying and enrichment reach
 * it like any other child. The mechanism, such as {@code "Software"} or {@code "HSM"}, is reported
 * only when the caller supplies it.
 */
public final class SecuredBy extends Property {
    @Nullable private final String mechanism;

    public SecuredBy(@Nonnull Algorithm algorithm) {
        this(algorithm, null);
    }

    public SecuredBy(@Nonnull Algorithm algorithm, @Nullable String mechanism) {
        super(SecuredBy.class, algorithm.getDetectionContext());
        if (mechanism != null && mechanism.isBlank()) {
            throw new IllegalArgumentException("A supplied mechanism must be nonblank");
        }
        this.mechanism = mechanism;
        put(algorithm);
    }

    private SecuredBy(@Nonnull SecuredBy securedBy) {
        super(SecuredBy.class, securedBy.detectionLocation);
        this.mechanism = securedBy.mechanism;
        securedBy.children.values().forEach(child -> put(child.deepCopy()));
    }

    @Nonnull
    public Optional<Algorithm> getAlgorithm() {
        return children.values().stream()
                .filter(Algorithm.class::isInstance)
                .map(Algorithm.class::cast)
                .findFirst();
    }

    @Nonnull
    public Optional<String> getMechanism() {
        return Optional.ofNullable(mechanism);
    }

    @Override
    public void put(@Nonnull INode child) {
        // A key has one protecting algorithm, so a new one replaces the old whatever its kind.
        if (child instanceof Algorithm) {
            children.values().removeIf(Algorithm.class::isInstance);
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
                && Objects.equals(getAlgorithm(), other.getAlgorithm());
    }

    @Override
    public int hashCode() {
        // Leave out the algorithm, which enrichment can replace while the node is in a hash set.
        return Objects.hash(super.hashCode(), mechanism);
    }
}
