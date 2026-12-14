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
import java.util.Objects;
import javax.annotation.Nonnull;

/** One TLS key exchange choice. A hybrid group contains both a key agreement and a KEM. */
public final class NamedGroup extends Property {
    @Nonnull private final String name;

    public NamedGroup(@Nonnull String name, @Nonnull DetectionLocation detectionLocation) {
        super(NamedGroup.class, detectionLocation);
        this.name = name;
    }

    @Nonnull
    @Override
    public String asString() {
        return name;
    }

    @Nonnull
    @Override
    public NamedGroup deepCopy() {
        final NamedGroup copy = new NamedGroup(name, detectionLocation);
        children.values().forEach(child -> copy.put(child.deepCopy()));
        return copy;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof NamedGroup group && super.equals(group) && name.equals(group.name);
    }

    @Override
    public int hashCode() {
        return Objects.hash(super.hashCode(), name);
    }
}
