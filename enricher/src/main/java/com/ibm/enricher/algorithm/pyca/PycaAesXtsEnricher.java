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
package com.ibm.enricher.algorithm.pyca;

import com.ibm.enricher.IEnricher;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.mode.XTS;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Converts PyCA's combined XTS key length to the length of one AES key. */
public final class PycaAesXtsEnricher implements IEnricher {
    @Override
    @Nonnull
    public INode enrich(@Nonnull INode node) {
        if (!(node instanceof AES aes) || !(aes.getMode().orElse(null) instanceof XTS)) {
            return node;
        }

        // Use the detected length once so repeat enrichment keeps the normalized size.
        @Nullable final KeyLength combinedKeyLength = aes.getKeyLength().orElse(null);
        if (combinedKeyLength == null || combinedKeyLength.getOrigin() != NodeOrigin.DETECTED) {
            return aes;
        }

        // Each valid combined length describes two equal-length AES keys.
        final int combinedBits = combinedKeyLength.getValue();
        if (combinedBits == 256 || combinedBits == 512) {
            aes.put(
                    new KeyLength(
                            combinedBits / 2,
                            combinedKeyLength.getDetectionContext(),
                            NodeOrigin.ENRICHED));
        } else {
            aes.removeChildOfType(KeyLength.class);
        }
        return aes;
    }
}
