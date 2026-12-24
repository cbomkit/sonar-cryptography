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

public final class ClassicalBitSecurityLevel extends Property implements IScalarParameter<Integer> {

    @Nonnull private final Integer bitSecurityLevel; // in bit

    public ClassicalBitSecurityLevel(
            @Nonnull Integer value, @Nonnull DetectionLocation detectionLocation) {
        super(ClassicalBitSecurityLevel.class, detectionLocation);
        this.bitSecurityLevel = value;
    }

    private ClassicalBitSecurityLevel(
            @Nonnull ClassicalBitSecurityLevel classicalBitSecurityLevel) {
        super(
                classicalBitSecurityLevel.type,
                classicalBitSecurityLevel.detectionLocation,
                classicalBitSecurityLevel.children);
        this.bitSecurityLevel = classicalBitSecurityLevel.bitSecurityLevel;
    }

    @Nonnull
    @Override
    public Integer getValue() {
        return bitSecurityLevel;
    }

    @Nonnull
    @Override
    public String asString() {
        return bitSecurityLevel.toString();
    }

    @Nonnull
    @Override
    public INode deepCopy() {
        ClassicalBitSecurityLevel copy = new ClassicalBitSecurityLevel(this);
        for (INode child : this.children.values()) {
            copy.children.put(child.getKind(), child.deepCopy());
        }
        return copy;
    }

    @Override
    public boolean equals(Object object) {
        if (this == object) return true;
        if (!(object instanceof ClassicalBitSecurityLevel classicalBitSecurityLevel)) return false;
        if (!super.equals(object)) return false;
        return Objects.equals(bitSecurityLevel, classicalBitSecurityLevel.bitSecurityLevel);
    }

    @Override
    public int hashCode() {
        return Objects.hash(super.hashCode(), bitSecurityLevel);
    }
}
