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
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;
import javax.annotation.Nonnull;

/** One child holds all the component properties because a node has only one child per kind. */
final class AssetProperties extends Property {
    @Nonnull private final Set<AssetProperty> values;

    private AssetProperties(
            @Nonnull DetectionLocation location, @Nonnull Set<AssetProperty> values) {
        super(AssetProperties.class, location);
        this.values = values;
    }

    static void add(@Nonnull IAsset asset, @Nonnull AssetProperty property) {
        // Recasts can share children. Replace the set rather than mutating a shared child.
        final Set<AssetProperty> values = new LinkedHashSet<>(of(asset));
        if (values.add(property)) {
            asset.put(
                    new AssetProperties(
                            asset.getDetectionContext(), Collections.unmodifiableSet(values)));
        }
    }

    @Nonnull
    static Set<AssetProperty> of(@Nonnull IAsset asset) {
        return asset.getChildren().get(AssetProperties.class) instanceof AssetProperties properties
                ? properties.values
                : Set.of();
    }

    @Nonnull
    @Override
    public String asString() {
        return values.toString();
    }

    @Nonnull
    @Override
    public INode deepCopy() {
        final AssetProperties copy = new AssetProperties(detectionLocation, values);
        children.values().forEach(child -> copy.put(child.deepCopy()));
        return copy;
    }

    @Override
    public boolean equals(Object object) {
        return object instanceof AssetProperties other
                && super.equals(other)
                && values.equals(other.values);
    }

    @Override
    public int hashCode() {
        return Objects.hash(super.hashCode(), values);
    }
}
