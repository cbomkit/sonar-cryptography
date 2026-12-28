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

import javax.annotation.Nonnull;

/** An algorithm, mode or padding defined by its kind, base name and child parameters. */
public interface INamedParameter extends IAlgorithmParameter {
    /** The base name before any parameters are included in the display name. */
    @Nonnull
    String getName();

    /**
     * Compares the kind, base name and {@link IAlgorithmParameter} children recursively. Detection
     * locations, origins and functions describe individual uses and are ignored.
     */
    @Override
    default boolean hasSameStructureAs(@Nonnull INode other) {
        return other instanceof INamedParameter named
                && getKind() == named.getKind()
                && getName().equals(named.getName())
                && hasSameParameters(named);
    }

    private boolean hasSameParameters(@Nonnull INamedParameter other) {
        // Each parent has at most one parameter of each kind, regardless of insertion order.
        int matched = 0;
        for (INode child : getChildren().values()) {
            if (!(child instanceof IAlgorithmParameter parameter)) {
                continue;
            }
            final INode counterpart = other.getChildren().get(parameter.getKind());
            if (!(counterpart instanceof IAlgorithmParameter)
                    || !parameter.hasSameStructureAs(counterpart)) {
                return false;
            }
            matched++;
        }

        // Reject extra parameters on the other node while ignoring usage metadata.
        return matched
                == other.getChildren().values().stream()
                        .filter(IAlgorithmParameter.class::isInstance)
                        .count();
    }
}
