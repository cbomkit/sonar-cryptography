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
import java.util.Objects;
import javax.annotation.Nonnull;

public final class ParameterSetIdentifier extends Property implements IScalarParameter<String> {
    @Nonnull private final String value;

    public ParameterSetIdentifier(
            @Nonnull String value, @Nonnull DetectionLocation detectionLocation) {
        super(ParameterSetIdentifier.class, detectionLocation);
        this.value = value;
    }

    public ParameterSetIdentifier(
            @Nonnull String value,
            @Nonnull DetectionLocation detectionLocation,
            @Nonnull NodeOrigin origin) {
        super(ParameterSetIdentifier.class, detectionLocation, origin);
        this.value = value;
    }

    private ParameterSetIdentifier(@Nonnull ParameterSetIdentifier parameterSetIdentifier) {
        super(
                parameterSetIdentifier.type,
                parameterSetIdentifier.detectionLocation,
                parameterSetIdentifier.children,
                parameterSetIdentifier.origin);
        this.value = parameterSetIdentifier.value;
    }

    @Nonnull
    @Override
    public String getValue() {
        return value;
    }

    @Nonnull
    @Override
    public String asString() {
        return value;
    }

    @Nonnull
    @Override
    public INode deepCopy() {
        ParameterSetIdentifier copy = new ParameterSetIdentifier(this);
        for (INode child : this.children.values()) {
            copy.children.put(child.getKind(), child.deepCopy());
        }
        return copy;
    }

    @Override
    public boolean equals(Object object) {
        if (this == object) return true;
        if (!(object instanceof ParameterSetIdentifier that)) return false;
        if (!super.equals(object)) return false;
        return Objects.equals(value, that.value);
    }

    @Override
    public int hashCode() {
        return Objects.hash(super.hashCode(), value);
    }
}
