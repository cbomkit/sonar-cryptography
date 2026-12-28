/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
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
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.utils.DetectionLocation;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * <h2>RSA-PSS (RSA Probabilistic Signature Scheme)</h2>
 *
 * <p>
 *
 * <h3>Specification</h3>
 *
 * <ul>
 *   <li>https://www.cryptosys.net/pki/manpki/pki_rsaschemes.html
 *   <li>https://cyclonedx.org/schema/cryptography-defs.json (algorithmName: RSASSA-PSS)
 * </ul>
 *
 * <h3>Other Names and Related Standards</h3>
 *
 * <ul>
 *   <li>RSASSA-PSS
 * </ul>
 */
public final class RSAssaPSS extends Algorithm implements ProbabilisticSignatureScheme {
    public static final String OID = "1.2.840.113549.1.1.10";
    @Nullable private final Class<? extends INode> hashParameterKind;

    @Override
    public @Nonnull String asString() {
        // The registry places the declared hash before the optional signing key length.
        final StringBuilder name = new StringBuilder(getName());
        if (hashParameterKind != null) {
            hasChildOfType(hashParameterKind)
                    .ifPresent(hash -> name.append("-").append(hash.asString()));
        }
        hasChildOfType(KeyLength.class).ifPresent(bits -> name.append("-").append(bits.asString()));
        return name.toString();
    }

    public RSAssaPSS(@Nonnull DetectionLocation detectionLocation) {
        this(detectionLocation, null);
    }

    /**
     * A hash declared by the PSS parameters identifies the scheme. A digest observed alongside a
     * signing operation alone does not establish that parameter.
     */
    public RSAssaPSS(
            @Nonnull DetectionLocation detectionLocation, @Nullable MessageDigest hashAlgorithm) {
        super("RSA-PSS", ProbabilisticSignatureScheme.class, detectionLocation);
        hashParameterKind = hashAlgorithm == null ? null : hashAlgorithm.getKind();
        if (hashAlgorithm != null) {
            put(hashAlgorithm);
        }
    }
}
