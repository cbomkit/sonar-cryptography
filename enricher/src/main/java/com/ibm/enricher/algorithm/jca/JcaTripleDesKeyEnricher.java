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
package com.ibm.enricher.algorithm.jca;

import com.ibm.enricher.IEnricher;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.EnrichmentHints;
import com.ibm.mapper.model.EnrichmentHints.EncodedKeyLength;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.algorithms.TripleDES;
import javax.annotation.Nonnull;

/** DESede encodes one parity bit per byte in both two-key and three-key SecretKeySpecs. */
public final class JcaTripleDesKeyEnricher implements IEnricher {
    @Override
    @Nonnull
    public INode enrich(@Nonnull INode node) {
        if (node instanceof SecretKey key
                && key.getChildren().get(BlockCipher.class) instanceof TripleDES cipher) {
            // Reorganization copies the key length to the cipher unless it has one of its own.
            removeParity(key);
            removeParity(cipher);
        }
        return node;
    }

    private static void removeParity(@Nonnull INode node) {
        if (node.getChildren().get(KeyLength.class) instanceof KeyLength length
                && EnrichmentHints.has(length, new EncodedKeyLength())) {
            final int bits = length.getValue();
            if (bits == 128 || bits == 192) {
                node.put(
                        new KeyLength(
                                bits - bits / Byte.SIZE,
                                length.getDetectionContext(),
                                NodeOrigin.ENRICHED));
            }
        }
    }
}
