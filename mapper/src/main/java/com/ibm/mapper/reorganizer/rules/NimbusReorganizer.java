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
package com.ibm.mapper.reorganizer.rules;

import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.reorganizer.IReorganizerRule;
import com.ibm.mapper.reorganizer.builder.ReorganizerRuleBuilder;

public final class NimbusReorganizer {

    private NimbusReorganizer() {}

    /**
     * The mapped JWS header is a child of the signer, or a root if no signer matched. Apply its
     * parameters before the general signature merge so evidence stays at the signer constructor.
     */
    public static final IReorganizerRule APPLY_NIMBUS_JWS_HEADER =
            new ReorganizerRuleBuilder()
                    .createReorganizerRule("APPLY_NIMBUS_JWS_HEADER")
                    .forNodeKind(Signature.class)
                    .withDetectionCondition((node, parent, roots) ->
                            parent == null
                                    && node instanceof ECDSA signature
                                    && "nimbus-jose-jwt"
                                            .equals(signature.getDetectionContext().library())
                                    && (signature.getChildren().get(Signature.class)
                                                    instanceof ECDSA
                                            || signature.getDigest().isPresent()))
                    .perform((node, parent, roots) -> {
                        if (node.getChildren().get(Signature.class) instanceof ECDSA header) {
                            node.removeChildOfType(Signature.class);
                            header.getChildren().values().forEach(node::put);
                        } else if (node.hasChildOfType(Sign.class).isEmpty()
                                && node.hasChildOfType(Verify.class).isEmpty()) {
                            // An unsigned header alone is not evidence of a signature.
                            return roots.stream().filter(root -> root != node).toList();
                        }
                        return roots;
                    });
}
