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
package com.ibm.enricher.algorithm.pycryptodome;

import com.ibm.enricher.IEnricher;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.algorithms.ECDH;
import com.ibm.mapper.model.algorithms.X25519;
import com.ibm.mapper.model.algorithms.X448;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * PyCryptodome's {@code DH.key_agreement(...)} is detected as ECDH. Specialize the call only when
 * both keys identify the same X25519 or X448 algorithm.
 */
public final class PyCryptodomeKeyAgreementEnricher implements IEnricher {
    @Override
    @Nonnull
    public INode enrich(@Nonnull INode node) {
        if (!(node instanceof ECDH ecdh)) {
            return node;
        }

        @Nullable final INode privateAlgorithm = keyAlgorithm(ecdh, PrivateKey.class);
        @Nullable final INode publicAlgorithm = keyAlgorithm(ecdh, PublicKey.class);
        final KeyAgreement agreement;
        if (privateAlgorithm instanceof X25519 && publicAlgorithm instanceof X25519) {
            agreement = new X25519(ecdh.getDetectionContext());
        } else if (privateAlgorithm instanceof X448 && publicAlgorithm instanceof X448) {
            agreement = new X448(ecdh.getDetectionContext());
        } else {
            return ecdh;
        }

        // Keep the new algorithm's OID and curve while retaining the call's keys and functionality.
        for (INode child : ecdh.getChildren().values()) {
            if (agreement.hasChildOfType(child.getKind()).isEmpty()) {
                agreement.put(child);
            }
        }
        return agreement;
    }

    @Nullable private static INode keyAlgorithm(@Nonnull ECDH ecdh, @Nonnull Class<? extends Key> keyKind) {
        return ecdh.hasChildOfType(keyKind)
                .flatMap(key -> key.hasChildOfType(KeyAgreement.class))
                .orElse(null);
    }
}
