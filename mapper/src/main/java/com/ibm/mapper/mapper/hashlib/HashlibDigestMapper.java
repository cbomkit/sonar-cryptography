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
package com.ibm.mapper.mapper.hashlib;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.mapper.openssl.OpenSslMessageDigestMapper;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.algorithms.blake.BLAKE2b;
import com.ibm.mapper.model.algorithms.blake.BLAKE2s;
import com.ibm.mapper.model.algorithms.shake.CSHAKE;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Locale;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Python's hashlib constructors and the digest names accepted by hashlib.new(). */
public final class HashlibDigestMapper implements IMapper {
    private static final OpenSslMessageDigestMapper OPENSSL = new OpenSslMessageDigestMapper();

    @Nonnull
    @Override
    public Optional<MessageDigest> parse(
            @Nullable String name, @Nonnull DetectionLocation detectionLocation) {
        if (name == null) {
            return Optional.empty();
        }

        // CPython looks up its own constructor names with the exact spelling.
        return switch (name) {
            case "sha3_224",
                    "sha3_256",
                    "sha3_384",
                    "sha3_512",
                    "shake_128",
                    "shake_256",
                    "sha512_224",
                    "SHA512_224",
                    "sha512_256",
                    "SHA512_256" ->
                    OPENSSL.parse(name.replace('_', '-'), detectionLocation);
            case "blake2b" -> Optional.of(new BLAKE2b(detectionLocation));
            case "blake2s" -> Optional.of(new BLAKE2s(detectionLocation));
            default -> providerDigest(name, detectionLocation);
        };
    }

    /** hashlib.new also accepts case-insensitive provider names, including cSHAKE in OpenSSL 4. */
    @Nonnull
    private static Optional<MessageDigest> providerDigest(
            @Nonnull String name, @Nonnull DetectionLocation detectionLocation) {
        return switch (name.toLowerCase(Locale.ROOT)) {
            case "cshake128" -> Optional.of(new CSHAKE(128, detectionLocation));
            case "cshake256" -> Optional.of(new CSHAKE(256, detectionLocation));
            default -> OPENSSL.parse(name, detectionLocation);
        };
    }
}
