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
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.utils.DetectionLocation;
import javax.annotation.Nonnull;

/**
 * <h2>{@value #NAME}</h2>
 *
 * <p>The cost factor (the base-2 logarithm of the number of key-setup rounds) is held as the {@link
 * ParameterSetIdentifier}, so that {@link #asString()} yields e.g. {@code bcrypt-12}.
 *
 * <h3>Specification</h3>
 *
 * <ul>
 *   <li>https://www.usenix.org/legacy/events/usenix99/provos/provos.pdf
 *   <li>https://cyclonedx.org/schema/cryptography-defs.json (algorithmName: bcrypt)
 * </ul>
 *
 * <h3>Other Names and Related Standards</h3>
 *
 * <ul>
 *   <li>OpenBSD bcrypt
 * </ul>
 */
public final class BCrypt extends Algorithm implements PasswordBasedKeyDerivationFunction {
    private static final String NAME = "bcrypt";

    @Override
    public @Nonnull String asString() {
        return this.hasChildOfType(ParameterSetIdentifier.class)
                .map(cost -> this.name + "-" + cost.asString())
                .orElse(this.name);
    }

    public BCrypt(@Nonnull DetectionLocation detectionLocation) {
        super(NAME, PasswordBasedKeyDerivationFunction.class, detectionLocation);
    }
}
