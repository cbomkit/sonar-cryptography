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

import com.ibm.mapper.model.algorithms.Argon2;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Objects;
import javax.annotation.Nonnull;

/** Argon2 memory, passes and parallelism form a single cost parameter. */
public final class Argon2Cost extends Property implements IScalarParameter<Argon2.Cost> {
    @Nonnull private final Argon2.Cost value;

    public Argon2Cost(@Nonnull Argon2.Cost value, @Nonnull DetectionLocation detectionLocation) {
        super(Argon2Cost.class, detectionLocation);
        this.value = value;
    }

    @Nonnull
    @Override
    public Argon2.Cost getValue() {
        return value;
    }

    @Nonnull
    @Override
    public String asString() {
        return value.memoryKiB() + "-" + value.passes() + "-" + value.parallelism();
    }

    @Nonnull
    @Override
    public Argon2Cost deepCopy() {
        // Reuse the immutable cost tuple and copy the mutable child tree.
        final Argon2Cost copy = new Argon2Cost(value, detectionLocation);
        for (INode child : children.values()) {
            copy.put(child.deepCopy());
        }
        return copy;
    }

    @Override
    public boolean equals(Object object) {
        return object instanceof Argon2Cost other
                && super.equals(other)
                && value.equals(other.value);
    }

    @Override
    public int hashCode() {
        return Objects.hash(super.hashCode(), value);
    }
}
