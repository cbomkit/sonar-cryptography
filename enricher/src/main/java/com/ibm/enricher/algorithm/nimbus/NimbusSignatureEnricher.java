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
package com.ibm.enricher.algorithm.nimbus;

import com.ibm.enricher.IEnricher;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Identifier;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.curves.Secp256k1;
import com.ibm.mapper.model.curves.Secp256r1;
import com.ibm.mapper.model.curves.Secp384r1;
import com.ibm.mapper.model.curves.Secp521r1;
import javax.annotation.Nonnull;

/** RFC 7518 section 3.4 and RFC 8812 section 3.2 specify the curve and digest for each JWS alg. */
public final class NimbusSignatureEnricher implements IEnricher {
    @Override
    @Nonnull
    public INode enrich(@Nonnull INode node) {
        if (node instanceof ECDSA signature
                && signature.getChildren().get(Identifier.class) instanceof Identifier algorithm) {
            signature.removeChildOfType(Identifier.class);
            var location = algorithm.getDetectionContext();
            switch (algorithm.getValue()) {
                case "ES256" -> specify(signature, new Secp256r1(location), 256);
                case "ES256K" -> specify(signature, new Secp256k1(location), 256);
                case "ES384" -> specify(signature, new Secp384r1(location), 384);
                case "ES512" -> specify(signature, new Secp521r1(location), 512);
                default -> {
                    // An unrecognized header leaves the signer's curve and digest unspecified.
                }
            }
        }
        return node;
    }

    private static void specify(
            @Nonnull ECDSA signature, @Nonnull EllipticCurve curve, int digestBits) {
        signature.put(curve);
        signature.put(new SHA2(digestBits, curve.getDetectionContext()));
    }
}
