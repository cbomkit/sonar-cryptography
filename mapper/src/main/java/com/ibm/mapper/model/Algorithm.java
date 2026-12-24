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
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public class Algorithm implements IAlgorithm, Cloneable {
    @Nonnull protected Map<Class<? extends INode>, INode> children;
    @Nonnull protected final Class<? extends IPrimitive> kind;
    @Nonnull protected final DetectionLocation detectionLocation;
    @Nonnull protected final String name;
    @Nonnull protected final NodeOrigin origin;

    public Algorithm(
            @Nonnull IAlgorithm algorithm, @Nonnull final Class<? extends IPrimitive> asKind) {
        this.name = algorithm.getName();
        this.children = new HashMap<>(algorithm.getChildren());
        this.detectionLocation = algorithm.getDetectionContext();
        this.kind = asKind;
        this.origin = algorithm.getOrigin();
    }

    public Algorithm(
            @Nonnull String name,
            @Nonnull final Class<? extends IPrimitive> asKind,
            @Nonnull DetectionLocation detectionLocation) {
        this(name, asKind, detectionLocation, NodeOrigin.DETECTED);
    }

    public Algorithm(
            @Nonnull String name,
            @Nonnull final Class<? extends IPrimitive> asKind,
            @Nonnull DetectionLocation detectionLocation,
            @Nonnull NodeOrigin origin) {
        this.name = name;
        this.children = new HashMap<>();
        this.detectionLocation = detectionLocation;
        this.kind = asKind;
        this.origin = origin;
    }

    @Override
    public boolean equals(Object object) {
        if (this == object) return true;
        if (!(object instanceof Algorithm algorithm)) return false;
        return Objects.equals(kind, algorithm.kind)
                && Objects.equals(detectionLocation, algorithm.detectionLocation)
                && Objects.equals(name, algorithm.name);
    }

    @Override
    public int hashCode() {
        return Objects.hash(kind, detectionLocation, name);
    }

    /** Defining parameters stored outside the child map, if any. */
    @Nullable protected Object additionalParameters() {
        return null;
    }

    /** Whether the padding name distinguishes variants of this algorithm. */
    protected boolean includesPadding() {
        return true;
    }

    static boolean hasSameParameters(@Nonnull INode first, @Nonnull INode second) {
        // Consult both nodes so a specialized algorithm and a generic one compare symmetrically.
        final Object left = first instanceof Algorithm a ? a.additionalParameters() : null;
        final Object right = second instanceof Algorithm a ? a.additionalParameters() : null;
        if (!Objects.equals(left, right)) {
            return false;
        }

        // Only padding parameters can occur at two levels of the same definition.
        final List<INode> parameters = parametersOf(first);
        final List<INode> remaining = parametersOf(second);
        for (INode parameter : parameters) {
            if (!remaining.removeIf(candidate -> sameParameter(parameter, candidate))) {
                return false;
            }
        }
        return remaining.isEmpty();
    }

    @Nonnull
    private static List<INode> parametersOf(@Nonnull INode node) {
        // Keep references to this level's defining nodes. Ignore occurrence and usage metadata.
        final List<INode> parameters = new ArrayList<>();
        for (INode child : node.getChildren().values()) {
            if (child instanceof IAlgorithm
                    || child instanceof Mode
                    || child instanceof IScalarParameter<?>) {
                parameters.add(child);
            } else if (child instanceof Padding padding) {
                if (!(node instanceof Algorithm algorithm) || algorithm.includesPadding()) {
                    parameters.add(padding);
                }

                // Translators can place the same digest or mask on the cipher or its padding.
                for (INode nested : parametersOf(padding)) {
                    final INode direct = node.getChildren().get(nested.getKind());
                    if (direct == null || !direct.hasSameStructureAs(nested)) {
                        parameters.add(nested);
                    }
                }
            }
        }
        return parameters;
    }

    private static boolean sameParameter(@Nonnull INode first, @Nonnull INode second) {
        // The enclosing algorithm already compares the padding's children alongside its own.
        if (first instanceof Padding padding && second instanceof Padding other) {
            return padding.getName().equals(other.getName());
        }
        return first.hasSameStructureAs(second);
    }

    @Nonnull
    public String getName() {
        return name;
    }

    @Nonnull
    public Class<? extends IPrimitive> getKind() {
        return kind;
    }

    @Nonnull
    @Override
    public String asString() {
        return getName();
    }

    /**
     * Composes this algorithm's name as {@code base[-keyLength][-mode][-padding]} following the
     * CycloneDX pattern format (https://cyclonedx.org/registry/cryptography/#pattern-format). Only
     * the parameters flagged {@code true} — and only when present as children — are appended.
     */
    @Nonnull
    protected String composeName(boolean keyLength, boolean mode, boolean padding) {
        final StringBuilder sb = new StringBuilder(this.name);
        if (keyLength) {
            this.hasChildOfType(KeyLength.class)
                    .ifPresent(k -> sb.append("-").append(k.asString()));
        }
        if (mode) {
            this.hasChildOfType(Mode.class).ifPresent(m -> sb.append("-").append(m.asString()));
        }
        if (padding) {
            this.hasChildOfType(Padding.class).ifPresent(p -> sb.append("-").append(p.asString()));
        }
        return sb.toString();
    }

    @Nonnull
    @Override
    public DetectionLocation getDetectionContext() {
        return detectionLocation;
    }

    @Nonnull
    @Override
    public NodeOrigin getOrigin() {
        return origin;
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

    /**
     * Subclasses with mutable fields outside {@code children} must copy those fields themselves.
     */
    @Nonnull
    @Override
    public INode deepCopy() {
        try {
            // Subclasses keep their mutable state in children. Cloning preserves the concrete
            // algorithm type and metadata; the child tree must then be copied separately.
            Algorithm copy = (Algorithm) super.clone();
            copy.children = new HashMap<>();
            for (INode child : this.children.values()) {
                copy.children.put(child.getKind(), child.deepCopy());
            }
            return copy;
        } catch (CloneNotSupportedException exception) {
            throw new AssertionError(exception);
        }
    }

    public boolean is(@Nonnull final Class<? extends INode> type) {
        return this.getKind().equals(type);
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
    public String toString() {
        return name;
    }
}
