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

import java.util.Set;
import javax.annotation.Nonnull;

public interface IAsset extends ILocatedNode {
    /**
     * Adds a fact about the asset to its CycloneDX component. Use the detection location's keywords
     * for context specific to one occurrence.
     *
     * @throws IllegalArgumentException if the name is not namespaced or is reserved for library
     *     ranges
     */
    default void addProperty(@Nonnull String name, @Nonnull String value) {
        AssetProperties.add(this, new AssetProperty(name, value));
    }

    /** Distinct name/value pairs supplied by the caller, in insertion order. */
    @Nonnull
    default Set<AssetProperty> getProperties() {
        return AssetProperties.of(this);
    }
}
