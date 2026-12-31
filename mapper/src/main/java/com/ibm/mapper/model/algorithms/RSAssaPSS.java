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
import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.MaskGenerationFunction;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;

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

    /** Only a direct child supplies the signature hash. MGF1 can have its own digest. */
    @Override
    public @Nonnull Optional<MessageDigest> getDigest() {
        // Source scanners can put an unrecognized algorithm under the digest kind.
        return hasChildOfType(MessageDigest.class)
                .or(() -> hasChildOfType(ExtendableOutputFunction.class))
                .filter(MessageDigest.class::isInstance)
                .map(MessageDigest.class::cast);
    }

    /** {@code RSA-PSS[-{hashAlgorithm}][-{maskGenAlgorithm}][-{saltLength}][-{keyLength}]} */
    @Override
    public @Nonnull String asString() {
        // Append known parameters in CycloneDX registry order.
        final StringBuilder name = new StringBuilder(getName());
        getDigest().ifPresent(hash -> name.append("-").append(hash.asString()));
        hasChildOfType(MaskGenerationFunction.class)
                .ifPresent(mask -> name.append("-").append(mask.asString()));
        hasChildOfType(SaltLength.class)
                .ifPresent(salt -> name.append("-").append(salt.asString()));
        hasChildOfType(KeyLength.class).ifPresent(bits -> name.append("-").append(bits.asString()));
        return name.toString();
    }

    public RSAssaPSS(@Nonnull DetectionLocation detectionLocation) {
        super("RSA-PSS", ProbabilisticSignatureScheme.class, detectionLocation);
    }
}
