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
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import javax.annotation.Nonnull;

/** The digest-based OpenPGP string-to-key methods (RFC 9580, Sections 3.7.1.1–3). */
public final class OpenPgpS2k extends Algorithm implements PasswordBasedKeyDerivationFunction {
    private OpenPgpS2k(@Nonnull String method, @Nonnull MessageDigest digest) {
        super(
                "OpenPGP-S2K-" + method,
                PasswordBasedKeyDerivationFunction.class,
                digest.getDetectionContext());
        put(digest);
    }

    @Nonnull
    public static OpenPgpS2k simple(@Nonnull MessageDigest digest) {
        return new OpenPgpS2k("Simple", digest);
    }

    @Nonnull
    public static OpenPgpS2k salted(@Nonnull MessageDigest digest) {
        return new OpenPgpS2k("Salted", digest);
    }

    /** The decoded count measures input octets hashed, not iterations of the digest. */
    @Nonnull
    public static OpenPgpS2k iteratedAndSalted(@Nonnull MessageDigest digest, long octetCount) {
        final OpenPgpS2k s2k = new OpenPgpS2k("Iterated-Salted", digest);
        s2k.put(new ParameterSetIdentifier(octetCount + "-octets", digest.getDetectionContext()));
        return s2k;
    }

    @Override
    public @Nonnull String asString() {
        final StringBuilder result = new StringBuilder(name);
        hasChildOfType(MessageDigest.class)
                .ifPresent(digest -> result.append('-').append(digest.asString()));
        hasChildOfType(ParameterSetIdentifier.class)
                .ifPresent(count -> result.append('-').append(count.asString()));
        return result.toString();
    }
}
