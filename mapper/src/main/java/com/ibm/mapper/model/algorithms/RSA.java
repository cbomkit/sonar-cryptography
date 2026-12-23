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
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.MaskGenerationFunction;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.padding.OAEP;
import com.ibm.mapper.utils.DetectionLocation;
import javax.annotation.Nonnull;

/**
 * <h2>{@value #NAME}</h2>
 *
 * <p>
 *
 * <h3>Specification</h3>
 *
 * <ul>
 * </ul>
 *
 * <h3>Other Names and Related Standards</h3>
 *
 * <ul>
 *   *
 * </ul>
 */
public final class RSA extends Algorithm implements KeyAgreement, Signature, PublicKeyEncryption {
    private static final String NAME = "RSA";
    private static final String OID = "1.2.840.113549.1.1.1";

    @Override
    public @Nonnull String asString() {
        if (this.is(Signature.class)) {
            // A plain RSA signature (not RSA-PSS, which is RSAssaPSS) is PKCS#1 v1.5.
            final StringBuilder sb = new StringBuilder(this.name).append("-PKCS1-1.5");
            this.hasChildOfType(MessageDigest.class)
                    .ifPresent(node -> sb.append("-").append(node.asString()));
            this.hasChildOfType(KeyLength.class)
                    .ifPresent(node -> sb.append("-").append(node.asString()));
            return sb.toString();
        } else if (this.is(PublicKeyEncryption.class)) {
            // Some translators (e.g. Bouncy Castle) put OAEP parameters directly on RSA.
            if (hasChildOfType(Padding.class).orElse(null) instanceof OAEP oaep) {
                final StringBuilder sb = new StringBuilder(name).append("-OAEP");
                oaep.hasChildOfType(MessageDigest.class)
                        .or(() -> hasChildOfType(MessageDigest.class))
                        .ifPresent(digest -> sb.append('-').append(digest.asString()));
                oaep.hasChildOfType(MaskGenerationFunction.class)
                        .or(() -> hasChildOfType(MaskGenerationFunction.class))
                        .ifPresent(mask -> sb.append('-').append(mask.asString()));
                hasChildOfType(KeyLength.class)
                        .ifPresent(length -> sb.append('-').append(length.asString()));
                return sb.toString();
            }
            return composeName(true, false, false);
        }
        return this.name;
    }

    public RSA(@Nonnull DetectionLocation detectionLocation) {
        super(NAME, PublicKeyEncryption.class, detectionLocation);
        this.put(new Oid(OID, detectionLocation));
    }

    public RSA(int keyLength, @Nonnull DetectionLocation detectionLocation) {
        super(NAME, PublicKeyEncryption.class, detectionLocation);
        this.put(new KeyLength(keyLength, detectionLocation));
        this.put(new Oid(OID, detectionLocation));
    }

    public RSA(
            @Nonnull final Class<? extends IPrimitive> asKind,
            @Nonnull DetectionLocation detectionLocation) {
        super(NAME, asKind, detectionLocation);
        this.put(new Oid(OID, detectionLocation));
    }

    public RSA(@Nonnull final Class<? extends IPrimitive> asKind, @Nonnull RSA rsa) {
        super(rsa, asKind);
    }
}
