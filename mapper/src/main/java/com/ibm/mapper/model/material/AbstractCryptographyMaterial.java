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
import com.ibm.mapper.model.IAsset;
import com.ibm.mapper.model.ICryptographyMaterial;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.IProperty;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * One occurrence of material decoded by a scanner. The algorithm and asset properties are children.
 * References can form cycles. Add each target separately to the report; a reference to an
 * unreported target is omitted.
 *
 * <p>All metadata is public in the report. Keep material bytes, digest values, signed content and
 * secrets out of the identity, format, properties and evidence.
 */
public abstract sealed class AbstractCryptographyMaterial implements IAsset, ICryptographyMaterial
        permits SignatureMaterial, DigestMaterial, TokenMaterial {
    /** A relationship reported by the caller, without any assertion of verification. */
    public record Reference(@Nonnull String role, @Nonnull IAsset target) {}

    @Nonnull private final UUID uuid;
    @Nonnull private final DetectionLocation location;
    @Nullable private final String identity;
    @Nullable private final Integer size;
    @Nullable private final String format;
    @Nullable private final Class<? extends IPrimitive> algorithmKind;
    @Nonnull private final Map<Class<? extends INode>, INode> children = new HashMap<>();
    @Nonnull private final List<Reference> references = new ArrayList<>();

    AbstractCryptographyMaterial(
            @Nonnull Builder<?> builder, @Nullable Class<? extends IPrimitive> algorithmKind) {
        this.uuid = UUID.randomUUID();
        this.location = builder.location;
        this.identity = builder.identity;
        this.size = builder.size;
        this.format = builder.format;
        this.algorithmKind = algorithmKind;
        if (builder.algorithm != null) {
            put(builder.algorithm);
        }
    }

    AbstractCryptographyMaterial(@Nonnull AbstractCryptographyMaterial source) {
        this.uuid = source.uuid;
        this.location = source.location;
        this.identity = source.identity;
        this.size = source.size;
        this.format = source.format;
        this.algorithmKind = source.algorithmKind;
        source.children.values().forEach(child -> put(child.deepCopy()));
        references.addAll(source.references);
    }

    @Nonnull
    public UUID getUuid() {
        return uuid;
    }

    @Nonnull
    public Optional<String> getIdentity() {
        return Optional.ofNullable(identity);
    }

    /** Size in bits, when known. */
    @Nonnull
    public Optional<Integer> getSize() {
        return Optional.ofNullable(size);
    }

    @Nonnull
    public Optional<String> getFormat() {
        return Optional.ofNullable(format);
    }

    @Nonnull
    public Optional<Algorithm> getAlgorithm() {
        return children.values().stream()
                .filter(Algorithm.class::isInstance)
                .map(Algorithm.class::cast)
                .findFirst();
    }

    final void reference(@Nonnull String role, @Nonnull IAsset target) {
        // Two keys can compare equal yet have different UUIDs. Deduplicate after resolution.
        references.add(new Reference(role, Objects.requireNonNull(target, "target")));
    }

    @Nonnull
    public List<Reference> getReferences() {
        return Collections.unmodifiableList(references);
    }

    /** Copies the occurrence and its children, retaining references to the original targets. */
    @Nonnull
    @Override
    public abstract AbstractCryptographyMaterial deepCopy();

    @Override
    public final void put(@Nonnull INode child) {
        if (child instanceof Algorithm) {
            if (algorithmKind == null || !algorithmKind.isAssignableFrom(child.getKind())) {
                throw new IllegalArgumentException(
                        "Invalid algorithm for " + getKind().getSimpleName());
            }
            // A replacement may have a different primitive kind, e.g. RSA-PSS after ECDSA.
            children.values().removeIf(Algorithm.class::isInstance);
        } else if (!(child instanceof IProperty)) {
            throw new IllegalArgumentException(
                    "Material accepts only an algorithm and properties as children");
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
        return Collections.unmodifiableMap(children);
    }

    @Nonnull
    @Override
    public Optional<INode> hasChildOfType(@Nonnull Class<? extends INode> type) {
        return Optional.ofNullable(children.get(type));
    }

    @Override
    public void removeChildOfType(@Nonnull Class<? extends INode> type) {
        children.remove(type);
    }

    @Nonnull
    @Override
    public Class<? extends AbstractCryptographyMaterial> getKind() {
        return getClass();
    }

    @Override
    public boolean is(@Nonnull Class<? extends INode> type) {
        return getKind().equals(type);
    }

    @Nonnull
    @Override
    public String asString() {
        return getKind().getSimpleName() + "@" + uuid;
    }

    @Nonnull
    @Override
    public DetectionLocation getDetectionContext() {
        return location;
    }

    @Nonnull
    @Override
    public NodeOrigin getOrigin() {
        return NodeOrigin.DETECTED;
    }

    @Override
    public boolean equals(Object object) {
        return object instanceof AbstractCryptographyMaterial other && uuid.equals(other.uuid);
    }

    @Override
    public int hashCode() {
        return uuid.hashCode();
    }

    /** Supply only facts known for this occurrence. */
    public static final class Builder<T extends AbstractCryptographyMaterial> {
        @Nonnull private final DetectionLocation location;
        @Nonnull private final Function<Builder<T>, T> factory;
        @Nullable private String identity;
        @Nullable private Integer size;
        @Nullable private String format;
        @Nullable private Algorithm algorithm;

        Builder(@Nonnull DetectionLocation location, @Nonnull Function<Builder<T>, T> factory) {
            this.location = Objects.requireNonNull(location, "location");
            this.factory = factory;
        }

        /** Public identifier shared by copies of the same kind. Blank means occurrence-only. */
        @Nonnull
        public Builder<T> identity(@Nullable String identity) {
            this.identity = identity == null || identity.isBlank() ? null : identity;
            return this;
        }

        /** Size in bits. */
        @Nonnull
        public Builder<T> size(@Nullable Integer size) {
            if (size != null && size <= 0) {
                throw new IllegalArgumentException("Material size must be positive");
            }
            this.size = size;
            return this;
        }

        /** A scanner-defined label such as CMS. */
        @Nonnull
        public Builder<T> format(@Nullable String format) {
            this.format = format == null || format.isBlank() ? null : format;
            return this;
        }

        /** The producing algorithm for a digest or signature. A token links to its signature. */
        @Nonnull
        public Builder<T> algorithm(@Nullable Algorithm algorithm) {
            this.algorithm = algorithm;
            return this;
        }

        @Nonnull
        public T build() {
            return factory.apply(this);
        }
    }
}
