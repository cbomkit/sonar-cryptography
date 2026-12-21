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
package com.ibm.mapper.model.material;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Objects;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Supplies the facts known for one occurrence of material. Each kind has its own builder, so only
 * the kinds produced by an algorithm accept one.
 *
 * <p>Every value supplied here appears in the report. Keep material bytes, digest values, signed
 * content and secrets out of them.
 *
 * @param <T> the material to build
 * @param <B> the concrete builder, which each setter returns
 */
public abstract sealed class AbstractCryptographyMaterialBuilder<
                T extends AbstractCryptographyMaterial,
                B extends AbstractCryptographyMaterialBuilder<T, B>>
        permits SignatureMaterial.Builder, DigestMaterial.Builder, TokenMaterial.Builder {
    @Nonnull final DetectionLocation location;
    @Nullable final Class<? extends IPrimitive> algorithmKind;
    @Nullable String identity;
    @Nullable Integer size;
    @Nullable String format;
    @Nullable Algorithm algorithm;

    AbstractCryptographyMaterialBuilder(
            @Nonnull DetectionLocation location,
            @Nullable Class<? extends IPrimitive> algorithmKind) {
        this.location = Objects.requireNonNull(location, "location");
        this.algorithmKind = algorithmKind;
    }

    /**
     * Groups occurrences of the same kind, e.g. by the SHA-256 of a DER-encoded CMS {@code
     * SignerInfo}. The value appears verbatim in the component name {@code <type>@id:<identity>}.
     * Occurrences with equal identities merge, and the component lists the references of all of
     * them without verifying any. Compute the identifier over a whole encoding so that unrelated
     * material cannot claim it. Never derive it from a secret or the signed content alone, and omit
     * it when no safe identifier is available. A blank value means occurrence-only.
     */
    @Nonnull
    public B identity(@Nullable String identity) {
        this.identity = identity == null || identity.isBlank() ? null : identity;
        return self();
    }

    /** Size in bits. Supply it only when the encoding fixes it, as for a digest. */
    @Nonnull
    public B size(@Nullable Integer size) {
        if (size != null && size <= 0) {
            throw new IllegalArgumentException("Material size must be positive");
        }
        this.size = size;
        return self();
    }

    /**
     * A constant label chosen by the scanner, such as {@code CMS}. It appears verbatim in the
     * report. Never read it from the scanned file.
     */
    @Nonnull
    public B format(@Nullable String format) {
        this.format = format == null || format.isBlank() ? null : format;
        return self();
    }

    @Nonnull
    final B withAlgorithm(@Nullable Algorithm algorithm) {
        if (algorithm != null) {
            AbstractCryptographyMaterial.requireKind(
                    Objects.requireNonNull(algorithmKind, "algorithmKind"), algorithm);
        }
        this.algorithm = algorithm;
        return self();
    }

    /**
     * Builds one occurrence with a new UUID. The first material receives the supplied algorithm and
     * each later one its own copy, so no two materials share an instance.
     */
    @Nonnull
    public final T build() {
        final T material = create();

        // The material owns the instance it received. Later builds start from a copy taken now.
        if (algorithm != null) {
            algorithm = (Algorithm) algorithm.deepCopy();
        }
        return material;
    }

    @Nonnull
    abstract T create();

    @Nonnull
    abstract B self();
}
