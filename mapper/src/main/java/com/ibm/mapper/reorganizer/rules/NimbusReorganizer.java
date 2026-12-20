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

import com.ibm.mapper.ITranslator;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.reorganizer.IReorganizerRule;
import com.ibm.mapper.reorganizer.builder.ReorganizerRuleBuilder;
import java.util.ArrayList;

public final class NimbusReorganizer {

    private NimbusReorganizer() {}

    /**
     * A token must be signed. Either its header or the concrete signer can identify ECDSA. Keep
     * evidence at the signer constructor when available, otherwise at the sign call.
     */
    public static final IReorganizerRule APPLY_NIMBUS_JWS_HEADER =
            new ReorganizerRuleBuilder()
                    .createReorganizerRule("APPLY_NIMBUS_JWS_HEADER")
                    .forNodeKind(Signature.class)
                    .forNodeValue(ITranslator.UNKNOWN)
                    .withDetectionCondition((node, parent, roots) ->
                            parent == null
                                    && node.getLibrary()
                                            .filter("nimbus-jose-jwt"::equals)
                                            .isPresent())
                    .perform((node, parent, roots) -> {
                        var result = new ArrayList<>(roots);
                        result.remove(node);
                        if (!(node.getChildren().get(Sign.class) instanceof Sign sign)) {
                            return result;
                        }

                        var header = node.getChildren().get(Signature.class);
                        ECDSA signature;
                        if (sign.getChildren().get(Signature.class) instanceof ECDSA signer) {
                            sign.removeChildOfType(Signature.class);
                            signature = signer;
                        } else if (header instanceof ECDSA) {
                            signature = new ECDSA(sign.getDetectionContext());
                        } else {
                            return result;
                        }
                        if (header instanceof ECDSA) {
                            header.getChildren().values().forEach(signature::put);
                        }
                        signature.put(sign);
                        result.add(signature);
                        return result;
                    });
}
