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
import com.ibm.mapper.model.algorithms.TripleDES;
import java.util.HashSet;
import java.util.Set;
import javax.annotation.Nonnull;

/**
 * The immutable key used by {@link IAlgorithm#hasSameStructureAs}. Algorithms and modes contribute
 * their base names and nested parameters. Scalar parameters contribute their kind and value. Child
 * order is immaterial, and the snapshot retains no reference to the mutable input tree.
 */
public final class AlgorithmStructure {
    @Nonnull private final Node root;

    private record Node(
            @Nonnull Class<?> kind, @Nonnull Object value, @Nonnull Set<Node> children) {
        private Node(@Nonnull IAlgorithm algorithm) {
            this(algorithm.getKind(), algorithm.getName(), parametersOf(algorithm));
        }

        private Node(@Nonnull Class<?> kind, @Nonnull Object value) {
            this(kind, value, Set.of());
        }
    }

    AlgorithmStructure(@Nonnull IAlgorithm algorithm) {
        this.root = new Node(algorithm);
    }

    @Nonnull
    private static Set<Node> parametersOf(@Nonnull INode node) {
        // Argon2 stores its immutable cost tuple outside the child map.
        final Set<Node> parameters = new HashSet<>();
        if (node instanceof Argon2 argon2) {
            argon2.getCost().ifPresent(cost -> parameters.add(new Node(Argon2.Cost.class, cost)));
        }

        // Keep nested algorithms and mode parameters scoped to their parent.
        for (INode child : node.getChildren().values()) {
            if (child instanceof IAlgorithm algorithm) {
                parameters.add(new Node(algorithm));
            } else if (child instanceof IScalarParameter<?> scalar) {
                parameters.add(new Node(scalar.getKind(), scalar.getValue()));
            } else if (child instanceof Mode mode) {
                parameters.add(new Node(Mode.class, mode.getName(), parametersOf(mode)));
            } else if (child instanceof Padding padding) {
                // Triple DES defines its variants by key length and mode across providers (#719).
                if (!(node instanceof TripleDES)) {
                    parameters.add(new Node(Padding.class, padding.getName()));
                }

                // Translators attach the same parameters to the padding or to the cipher.
                parameters.addAll(parametersOf(padding));
            }
        }
        return Set.copyOf(parameters);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof AlgorithmStructure structure && root.equals(structure.root);
    }

    @Override
    public int hashCode() {
        return root.hashCode();
    }
}
