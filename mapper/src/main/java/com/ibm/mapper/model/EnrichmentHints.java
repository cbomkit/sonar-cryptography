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
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Facts about a call that an enricher needs to select a rule. Translation attaches them to the
 * affected node; enrichment removes them before output. A node has one child per kind, so all its
 * hints share a single property.
 */
public final class EnrichmentHints extends Property {
    /** Use immutable values with value equality, such as records or enum constants. */
    public interface Hint {
        @Nonnull
        String asString();
    }

    /**
     * The call requests the library default for this child kind. For example, {@code HMAC.new(key)}
     * requests a default {@link MessageDigest}, but {@code HMAC.new(key, digestmod=unknown)} does
     * not. The library enricher decides which digest to supply.
     */
    public record DefaultRequested(@Nonnull Class<? extends INode> kind) implements Hint {
        @Nonnull
        @Override
        public String asString() {
            return "DefaultRequested(" + kind.getSimpleName() + ")";
        }
    }

    /** This length counts the bits of a key's byte encoding, including any parity bits. */
    public record EncodedKeyLength() implements Hint {
        @Nonnull
        @Override
        public String asString() {
            return "EncodedKeyLength";
        }
    }

    @Nonnull private final Set<Hint> hints;

    private EnrichmentHints(@Nonnull DetectionLocation location, @Nonnull Set<Hint> hints) {
        super(EnrichmentHints.class, location);
        this.hints = Set.copyOf(hints);
    }

    public static void add(@Nonnull ILocatedNode node, @Nonnull Hint hint) {
        final Set<Hint> hints = new HashSet<>(hintsOf(node));
        if (hints.add(hint)) {
            node.put(new EnrichmentHints(node.getDetectionContext(), hints));
        }
    }

    public static boolean has(@Nonnull INode node, @Nonnull Hint hint) {
        return hintsOf(node).contains(hint);
    }

    @Nonnull
    private static Set<Hint> hintsOf(@Nonnull INode node) {
        return node.getChildren().get(EnrichmentHints.class) instanceof EnrichmentHints property
                ? property.hints
                : Set.of();
    }

    @Nonnull
    @Override
    public String asString() {
        return hints.stream().map(Hint::asString).sorted().collect(Collectors.joining(", "));
    }

    @Nonnull
    @Override
    public INode deepCopy() {
        final EnrichmentHints copy = new EnrichmentHints(detectionLocation, hints);
        children.values().forEach(child -> copy.put(child.deepCopy()));
        return copy;
    }

    @Override
    public boolean equals(@Nullable Object object) {
        return object instanceof EnrichmentHints other
                && super.equals(other)
                && hints.equals(other.hints);
    }

    @Override
    public int hashCode() {
        return Objects.hash(super.hashCode(), hints);
    }
}
