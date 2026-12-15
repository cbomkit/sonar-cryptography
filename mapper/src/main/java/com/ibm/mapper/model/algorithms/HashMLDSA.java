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

import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;

/**
 * <h2>HashML-DSA</h2>
 *
 * <p>The pre-hash variant of ML-DSA, which signs a digest of the message under a domain separator
 * that names the digest. Being this class is what makes a node pre-hash, so a node is reported as
 * HashML-DSA even when its digest is not known.
 *
 * <h3>Specification</h3>
 *
 * <ul>
 *   <li>https://csrc.nist.gov/pubs/fips/204/final
 *   <li>https://cyclonedx.org/schema/cryptography-defs.json (algorithmName: HashML-DSA)
 * </ul>
 */
public final class HashMLDSA extends MLDSA {

    private static final String NAME = "HashML-DSA";

    /**
     * Returns {@code HashML-DSA[-{parameterSet}][-{hashAlgorithm}]} as in the CycloneDX registry.
     */
    @Override
    @Nonnull
    public String asString() {
        final StringBuilder builtName = new StringBuilder(super.asString());
        getPreHash().ifPresent(node -> builtName.append("-").append(node.asString()));
        return builtName.toString();
    }

    /**
     * Returns the pre-hash digest. An extendable-output function is held under its own kind rather
     * than as a {@link MessageDigest}.
     */
    @Nonnull
    public Optional<INode> getPreHash() {
        return this.hasChildOfType(MessageDigest.class)
                .or(() -> this.hasChildOfType(ExtendableOutputFunction.class));
    }

    public HashMLDSA(@Nonnull DetectionLocation detectionLocation) {
        super(detectionLocation, NAME);
    }

    /** Constructs a HashML-DSA node whose digest, but not parameter set, is known. */
    public HashMLDSA(@Nonnull MessageDigest preHash) {
        this(preHash.getDetectionContext());
        this.put(preHash);
    }

    public HashMLDSA(int parameterSetIdentifier, @Nonnull DetectionLocation detectionLocation) {
        this(detectionLocation);
        this.put(
                new ParameterSetIdentifier(
                        String.valueOf(parameterSetIdentifier), detectionLocation));
    }

    public HashMLDSA(int parameterSetIdentifier, @Nonnull MessageDigest preHash) {
        this(parameterSetIdentifier, preHash.getDetectionContext());
        this.put(preHash);
    }
}
