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
package com.ibm.mapper.model.algorithms;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.utils.DetectionLocation;
import javax.annotation.Nonnull;

/**
 * <h2>{@value #NAME}</h2>
 *
 * <p>A hybrid KEM with a single fixed instantiation: ML-KEM-768 and X25519, combined with SHA3-256.
 * It therefore has no parameter set of its own.
 *
 * <h3>Specification</h3>
 *
 * <ul>
 *   <li>https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
 * </ul>
 *
 * <h3>Other Names and Related Standards</h3>
 *
 * <ul>
 *   <li>XWing
 * </ul>
 */
public final class XWing extends Algorithm implements KeyEncapsulationMechanism {
    private static final String NAME = "X-Wing";

    public XWing(@Nonnull DetectionLocation detectionLocation) {
        super(NAME, KeyEncapsulationMechanism.class, detectionLocation);
        // id-XWing, draft-connolly-cfrg-xwing-kem
        this.put(new Oid("1.3.6.1.4.1.62253.25722", detectionLocation));
    }

    /** X-Wing has a single instantiation, so a key length cannot select one and is not kept. */
    @Override
    public void put(@Nonnull INode child) {
        if (!(child instanceof KeyLength)) {
            super.put(child);
        }
    }
}
