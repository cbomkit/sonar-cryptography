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
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.utils.DetectionLocation;
import javax.annotation.Nonnull;

/**
 * <h2>{@value #NAME}</h2>
 *
 * <p>The CycloneDX registry has no pattern for SNOVA, so {@link #asString()} uses the parameter-set
 * names of the specification, e.g. {@code SNOVA_24_5_4} followed by the key-expansion and
 * secret-key-format variant, as in {@code SNOVA_24_5_4_SHAKE_ESK}.
 *
 * <h3>Specification</h3>
 *
 * <ul>
 *   <li>https://snova.pqclab.org
 *   <li>NIST additional digital signature schemes, round 2
 * </ul>
 *
 * <h3>Other Names and Related Standards</h3>
 *
 * <ul>
 *   <li>Simple Noncommutative-ring based UOV with key-randomness Alignment
 * </ul>
 */
public final class SNOVA extends Algorithm implements Signature {
    private static final String NAME = "SNOVA";

    @Override
    public @Nonnull String asString() {
        return this.hasChildOfType(ParameterSetIdentifier.class)
                .map(node -> this.name + "_" + node.asString())
                .orElse(this.name);
    }

    public SNOVA(@Nonnull DetectionLocation detectionLocation) {
        super(NAME, Signature.class, detectionLocation);
    }
}
