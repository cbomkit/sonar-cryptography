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
package com.ibm.mapper.model.algorithms;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.utils.DetectionLocation;
import javax.annotation.Nonnull;

/**
 * <h2>{@value #NAME}</h2>
 *
 * <p>The variant ({@code d}, {@code i} or {@code id}) is held as the {@link ParameterSetIdentifier}
 * and appended to the name, so that {@link #asString()} yields e.g. {@code Argon2id}.
 *
 * <h3>Specification</h3>
 *
 * <ul>
 *   <li>https://doi.org/10.17487/RFC9106
 *   <li>https://cyclonedx.org/schema/cryptography-defs.json (algorithmName: Argon2)
 * </ul>
 *
 * <h3>Other Names and Related Standards</h3>
 *
 * <ul>
 *   <li>Argon2d, Argon2i, Argon2id
 * </ul>
 */
public final class Argon2 extends Algorithm implements PasswordBasedKeyDerivationFunction {
    private static final String NAME = "Argon2";

    @Override
    public @Nonnull String asString() {
        return this.hasChildOfType(ParameterSetIdentifier.class)
                .map(variant -> this.name + variant.asString())
                .orElse(this.name);
    }

    public Argon2(@Nonnull DetectionLocation detectionLocation) {
        super(NAME, PasswordBasedKeyDerivationFunction.class, detectionLocation);
    }

    public Argon2(@Nonnull String variant, @Nonnull DetectionLocation detectionLocation) {
        this(detectionLocation);
        this.put(new ParameterSetIdentifier(variant, detectionLocation));
    }

    private Argon2(@Nonnull Argon2 algorithm) {
        super(algorithm);
    }

    @Nonnull
    @Override
    protected Argon2 copy() {
        return new Argon2(this);
    }

    public Argon2(@Nonnull final Class<? extends IPrimitive> asKind, @Nonnull Argon2 argon2) {
        super(argon2, asKind);
    }

    @Nonnull
    @Override
    public Argon2 asKind(@Nonnull Class<? extends IPrimitive> kind) {
        return new Argon2(kind, this);
    }
}
