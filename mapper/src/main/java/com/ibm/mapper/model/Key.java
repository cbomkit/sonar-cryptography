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
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public class Key implements IAsset, ICryptographyMaterial, Cloneable {
    @Nonnull protected Map<Class<? extends INode>, INode> children;
    @Nonnull protected final Class<? extends Key> kind;
    @Nonnull protected final DetectionLocation detectionLocation;
    @Nonnull protected final String name;
    @Nonnull private final UUID uuid;
    @Nullable private final String keyFormat;

    public Key(@Nonnull IAlgorithm algorithm) {
        this(algorithm, Key.class);
    }

    protected Key(
            @Nonnull Key key,
            @Nonnull DetectionLocation detectionLocation,
            @Nonnull final Class<? extends Key> asKind) {
        // Copies retain their identity; a different key kind needs its own output component.
        if (key.is(asKind)) {
            this.uuid = key.uuid;
        } else {
            this.uuid = UUID.randomUUID();
        }

        // Regenerate a fallback name when the recast receives a new identity.
        if (key.name.equals("key@" + key.uuid)) {
            this.name = "key@" + uuid;
        } else {
            this.name = key.name;
        }

        // Retain the original key's metadata and independently copy the child map.
        this.children = new LinkedHashMap<>(key.getChildren());
        this.detectionLocation = detectionLocation;
        this.kind = asKind;
        this.keyFormat = key.keyFormat;
    }

    protected Key(@Nonnull IAlgorithm algorithm, @Nonnull final Class<? extends Key> asKind) {
        this(algorithm.getDetectionContext(), null, algorithm, asKind);
    }

    protected Key(
            @Nonnull DetectionLocation detectionLocation,
            @Nullable String keyFormat,
            @Nullable IAlgorithm algorithm,
            @Nonnull Class<? extends Key> asKind) {
        this(detectionLocation, keyFormat, algorithm, null, asKind);
    }

    protected Key(
            @Nonnull DetectionLocation detectionLocation,
            @Nullable String keyFormat,
            @Nullable IAlgorithm algorithm,
            @Nullable SecuredBy securedBy,
            @Nonnull Class<? extends Key> asKind) {
        // Give keys a stable identity even when their algorithm is unknown.
        this.uuid = UUID.randomUUID();
        if (algorithm == null) {
            this.name = "key@" + uuid;
        } else {
            this.name = algorithm.getName();
        }

        // Record the key's type and occurrence independently of the algorithm.
        this.children = new LinkedHashMap<>();
        this.kind = asKind;
        this.detectionLocation = detectionLocation;
        this.keyFormat = keyFormat;

        // Only the supplied key algorithm belongs here; the envelope's algorithm stays wrapped.
        if (algorithm != null) {
            this.children.put(algorithm.getKind(), algorithm);
        }
        if (securedBy != null) {
            this.children.put(securedBy.getKind(), securedBy);
        }
    }

    @Nonnull
    public Optional<String> getKeyFormat() {
        return Optional.ofNullable(keyFormat);
    }

    @Nonnull
    public Optional<SecuredBy> getSecuredBy() {
        return hasChildOfType(SecuredBy.class).map(SecuredBy.class::cast);
    }

    @Nonnull
    public UUID getUuid() {
        return uuid;
    }

    @Nonnull
    public String getName() {
        return name;
    }

    @Nonnull
    @Override
    public String asString() {
        return name;
    }

    @Override
    public void put(@Nonnull INode child) {
        this.children.put(child.getKind(), child);
    }

    @Override
    public boolean hasChildren() {
        return !this.children.isEmpty();
    }

    @Nonnull
    @Override
    public Map<Class<? extends INode>, INode> getChildren() {
        return this.children;
    }

    @Override
    public boolean is(@Nonnull Class<? extends INode> type) {
        return this.kind.equals(type);
    }

    @Nonnull
    @Override
    public Class<? extends INode> getKind() {
        return this.kind;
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
        this.children.remove(nodeType);
    }

    /** Subclasses with mutable state outside the child tree must copy that state themselves. */
    @Nonnull
    @Override
    public INode deepCopy() {
        try {
            // Preserve the concrete key type and immutable metadata while isolating its children.
            Key copy = (Key) super.clone();
            copy.children = new LinkedHashMap<>();
            for (INode child : this.children.values()) {
                copy.children.put(child.getKind(), child.deepCopy());
            }
            return copy;
        } catch (CloneNotSupportedException exception) {
            throw new AssertionError(exception);
        }
    }

    @Override
    public boolean equals(Object object) {
        // Only another key needs a field comparison.
        if (this == object) {
            return true;
        }
        if (!(object instanceof Key key)) {
            return false;
        }

        // Identity and metadata together distinguish keys at the same occurrence.
        return Objects.equals(kind, key.kind)
                && Objects.equals(detectionLocation, key.detectionLocation)
                && Objects.equals(name, key.name)
                && Objects.equals(keyFormat, key.keyFormat);
    }

    @Override
    public int hashCode() {
        return Objects.hash(kind, detectionLocation, name, keyFormat);
    }
}
