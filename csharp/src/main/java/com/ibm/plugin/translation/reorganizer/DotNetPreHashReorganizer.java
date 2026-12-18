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
package com.ibm.plugin.translation.reorganizer;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.HashMLDSA;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.model.collections.MergeableCollection;
import com.ibm.mapper.model.functionality.Functionality;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.reorganizer.IReorganizerRule;
import com.ibm.mapper.reorganizer.builder.ReorganizerRuleBuilder;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;

/** A single .NET key can sign both pure and pre-hashed messages, even in the same method. */
final class DotNetPreHashReorganizer {
    private DotNetPreHashReorganizer() {}

    static final IReorganizerRule PRE_HASH_SIGNATURES =
            new ReorganizerRuleBuilder()
                    .createReorganizerRule("PRE_HASH_SIGNATURES")
                    .forNodeKind(Signature.class)
                    .withDetectionCondition((node, parent, roots) ->
                            parent == null
                                    && (node instanceof MLDSA || node instanceof SPHINCSPlus)
                                    && node.getChildren().get(MergeableCollection.class)
                                            instanceof MergeableCollection operations
                                    && operations.getCollection().stream()
                                            .allMatch(op ->
                                                    op instanceof Sign || op instanceof Verify))
                    .perform((node, parent, roots) -> signatures(node, roots));

    @Nonnull
    private static List<INode> signatures(@Nonnull INode key, @Nonnull List<INode> roots) {
        final MergeableCollection operations =
                (MergeableCollection) key.getChildren().get(MergeableCollection.class);
        key.removeChildOfType(MergeableCollection.class);
        final Map<String, Signature> variants = new LinkedHashMap<>();
        for (INode operation : operations.getCollection()) {
            final DetectionLocation location = ((Functionality) operation).getDetectionContext();
            final Signature signature =
                    key instanceof MLDSA ? new HashMLDSA(location) : new HashSLHDSA(location);
            key.hasChildOfType(ParameterSetIdentifier.class).ifPresent(signature::put);
            for (INode digest : List.copyOf(operation.getChildren().values())) {
                signature.put(digest);
                operation.removeChildOfType(digest.getKind());
            }
            // A sign and a verify with the same pre-hash describe one algorithm.
            variants.computeIfAbsent(signature.asString(), ignored -> signature).put(operation);
        }
        final List<INode> result = new ArrayList<>(roots);
        if (key.hasChildOfType(Sign.class).isEmpty()
                && key.hasChildOfType(Verify.class).isEmpty()) {
            result.remove(key);
        }
        result.addAll(variants.values());
        return result;
    }
}
