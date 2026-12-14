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
import com.ibm.mapper.model.EnrichmentHints;
import com.ibm.mapper.model.EnrichmentHints.DefaultRequested;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.algorithms.HMAC;
import com.ibm.mapper.model.algorithms.MD5;
import javax.annotation.Nonnull;

/** PyCryptodome's HMAC.new defaults to MD5 when digestmod is omitted or None. */
public final class PyCryptodomeHmacEnricher implements IEnricher {
    @Override
    @Nonnull
    public INode enrich(@Nonnull INode node) {
        if (node instanceof HMAC hmac
                && hmac.hasChildOfType(MessageDigest.class).isEmpty()
                && EnrichmentHints.has(hmac, new DefaultRequested(MessageDigest.class))) {
            hmac.put(new MD5(MessageDigest.class, hmac.getDetectionContext(), NodeOrigin.DEFAULT));
        }
        return node;
    }
}
