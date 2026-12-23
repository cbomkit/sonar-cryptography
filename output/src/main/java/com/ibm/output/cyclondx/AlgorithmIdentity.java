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
package com.ibm.output.cyclondx;

import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.ClassicalBitSecurityLevel;
import com.ibm.mapper.model.DigestSize;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.InitializationVectorLength;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.NonceLength;
import com.ibm.mapper.model.NumberOfIterations;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.TagLength;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.algorithms.Argon2;
import com.ibm.mapper.model.algorithms.TripleDES;
import java.util.HashSet;
import java.util.Set;
import javax.annotation.Nonnull;

/**
 * An immutable snapshot of an algorithm's definition. Locations, origins, functions and other
 * occurrence metadata can differ between uses of the same algorithm. Child order is immaterial.
 */
record AlgorithmIdentity(
        @Nonnull Class<? extends INode> kind,
        @Nonnull String name,
        @Nonnull Set<Parameter> parameters)
        implements ComponentRegistry.ComponentId {

    private static final Set<Class<? extends INode>> SCALAR_PARAMETERS =
            Set.of(
                    KeyLength.class,
                    DigestSize.class,
                    ParameterSetIdentifier.class,
                    EllipticCurve.class,
                    BlockSize.class,
                    TagLength.class,
                    InitializationVectorLength.class,
                    NonceLength.class,
                    SaltLength.class,
                    NumberOfIterations.class,
                    ClassicalBitSecurityLevel.class,
                    Version.class);

    private record Parameter(
            @Nonnull Class<?> kind, @Nonnull Object value, @Nonnull Set<Parameter> children) {
        private Parameter(@Nonnull Class<?> kind, @Nonnull Object value) {
            this(kind, value, Set.of());
        }
    }

    @Nonnull
    static AlgorithmIdentity of(@Nonnull IAlgorithm algorithm) {
        return new AlgorithmIdentity(
                algorithm.getKind(), algorithm.getName(), parametersOf(algorithm));
    }

    @Nonnull
    private static Set<Parameter> parametersOf(@Nonnull INode node) {
        final Set<Parameter> parameters = new HashSet<>();

        // Argon2 stores its immutable cost tuple outside the child map.
        if (node instanceof Argon2 argon2) {
            argon2.getCost()
                    .ifPresent(cost -> parameters.add(new Parameter(Argon2.Cost.class, cost)));
        }

        // Keep nested algorithms and mode parameters scoped to their parent.
        for (INode child : node.getChildren().values()) {
            if (child instanceof IAlgorithm algorithm) {
                parameters.add(
                        new Parameter(
                                algorithm.getKind(), algorithm.getName(), parametersOf(algorithm)));
            } else if (child instanceof Mode mode) {
                parameters.add(new Parameter(Mode.class, mode.getName(), parametersOf(mode)));
            } else if (child instanceof Padding padding) {
                // Triple DES defines its variants by key length and mode across providers (#719).
                if (!(node instanceof TripleDES)) {
                    parameters.add(new Parameter(Padding.class, padding.getName()));
                }

                // Translators attach the same parameters to the padding or to the cipher.
                parameters.addAll(parametersOf(padding));
            } else if (SCALAR_PARAMETERS.contains(child.getKind())) {
                parameters.add(new Parameter(child.getKind(), child.asString()));
            }
        }
        return Set.copyOf(parameters);
    }
}
