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
import com.ibm.mapper.model.AssetProperty;
import com.ibm.mapper.model.IAsset;
import com.ibm.mapper.model.ICryptographyMaterial;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * One occurrence of material decoded by a scanner. Its algorithm is the only child. Properties and
 * references are kept outside the child map, and references can form cycles. Add each target
 * separately to the report; a reference to an unreported target is omitted.
 *
 * <p>All metadata is public in the report. Keep material bytes, digest values, signed content and
 * secrets out of the identity, format, properties and evidence.
 *
 * <p>The permitted kinds will grow as scanners need them, for example ciphertext or shared secrets.
 * Select a kind with {@link #is(Class)} or {@code instanceof}, and give any switch over the kinds a
 * default branch.
 */
public abstract sealed class AbstractCryptographyMaterial implements IAsset, ICryptographyMaterial
        permits SignatureMaterial, DigestMaterial, TokenMaterial {
    /** What a reference states about its target. The writer maps each role to a CycloneDX type. */
    public enum Role {
        SIGNER,
        DIGEST,
        TIMESTAMP,
        SIGNATURE
    }

    /** A relationship reported by the caller, without any assertion of verification. */
    public record Reference(@Nonnull Role role, @Nonnull IAsset target) {}

    @Nonnull private final UUID uuid;
    @Nonnull private final DetectionLocation location;
    @Nullable private final String identity;
    @Nullable private final Integer size;
    @Nullable private final String format;
    @Nullable private final Class<? extends IPrimitive> algorithmKind;
    @Nonnull private final Map<Class<? extends INode>, INode> children = new HashMap<>();
    @Nonnull private final Set<AssetProperty> properties = new LinkedHashSet<>();
    @Nonnull private final List<Reference> references = new ArrayList<>();

    AbstractCryptographyMaterial(@Nonnull AbstractCryptographyMaterialBuilder<?, ?> builder) {
        this.uuid = UUID.randomUUID();
        this.location = builder.location;
        this.identity = builder.identity;
        this.size = builder.size;
        this.format = builder.format;
        this.algorithmKind = builder.algorithmKind;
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

        // Copy the algorithm and properties, but keep referring to the same targets.
        source.children.values().forEach(child -> put(child.deepCopy()));
        properties.addAll(source.properties);
        references.addAll(source.references);
    }

    /** Rejects an algorithm that cannot produce this material, such as RSA as encryption. */
    static void requireKind(
            @Nonnull Class<? extends IPrimitive> kind, @Nonnull Algorithm algorithm) {
        if (!kind.isAssignableFrom(algorithm.getKind())) {
            throw new IllegalArgumentException(
                    "Expected a "
                            + kind.getSimpleName()
                            + " algorithm, but "
                            + algorithm.getName()
                            + " has kind "
                            + algorithm.getKind().getSimpleName());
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

    /** Size in bits, when known. */
    @Nonnull
    public Optional<Integer> getSize() {
        return Optional.ofNullable(size);
    }

    @Nonnull
    public Optional<String> getFormat() {
        return Optional.ofNullable(format);
    }

    /**
     * The algorithm of any kind. A lookup by {@code Signature.class} misses RSA-PSS, which is a
     * {@code ProbabilisticSignatureScheme}.
     */
    @Nonnull
    public Optional<Algorithm> getAlgorithm() {
        return children.values().stream()
                .filter(Algorithm.class::isInstance)
                .map(Algorithm.class::cast)
                .findFirst();
    }

    final void reference(@Nonnull Role role, @Nonnull IAsset target) {
        // Two keys can compare equal yet have different UUIDs. Deduplicate after resolution.
        references.add(new Reference(role, Objects.requireNonNull(target, "target")));
    }

    @Nonnull
    public List<Reference> getReferences() {
        return Collections.unmodifiableList(references);
    }

    @Override
    public void addProperty(@Nonnull String name, @Nonnull String value) {
        properties.add(new AssetProperty(name, value));
    }

    @Nonnull
    @Override
    public Set<AssetProperty> getProperties() {
        return Collections.unmodifiableSet(properties);
    }

    /** Copies the occurrence and its algorithm, retaining references to the original targets. */
    @Nonnull
    @Override
    public abstract AbstractCryptographyMaterial deepCopy();

    /**
     * Sets the algorithm, replacing any previous one. Use {@link #addProperty} for facts and the
     * typed methods of each kind for references.
     *
     * @throws IllegalArgumentException if the node is not an algorithm this material can have
     */
    @Override
    public final void put(@Nonnull INode child) {
        // Only the kinds produced by an algorithm have a child, and only that algorithm.
        if (algorithmKind == null) {
            throw new IllegalArgumentException(getKind().getSimpleName() + " has no children");
        }
        if (!(child instanceof Algorithm algorithm)) {
            throw new IllegalArgumentException(
                    getKind().getSimpleName() + " accepts only its algorithm as a child");
        }
        requireKind(algorithmKind, algorithm);

        // A replacement may have a different primitive kind, e.g. RSA-PSS after ECDSA.
        children.clear();
        children.put(algorithm.getKind(), algorithm);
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

    /** The component name: {@code <type>@id:<identity>}, or {@code <type>@<uuid>} without one. */
    @Nonnull
    @Override
    public String asString() {
        return typeName() + "@" + getIdentity().map(id -> "id:" + id).orElseGet(uuid::toString);
    }

    @Nonnull
    private String typeName() {
        return switch (this) {
            case SignatureMaterial signature -> "signature";
            case DigestMaterial digest -> "digest";
            case TokenMaterial token -> "token";
        };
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
}
