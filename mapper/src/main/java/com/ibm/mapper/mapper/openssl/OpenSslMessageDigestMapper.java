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
package com.ibm.mapper.mapper.openssl;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.algorithms.MD2;
import com.ibm.mapper.model.algorithms.MD4;
import com.ibm.mapper.model.algorithms.MD5;
import com.ibm.mapper.model.algorithms.RIPEMD;
import com.ibm.mapper.model.algorithms.SHA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SHA3;
import com.ibm.mapper.model.algorithms.SM3;
import com.ibm.mapper.model.algorithms.Whirlpool;
import com.ibm.mapper.model.algorithms.blake.BLAKE2b;
import com.ibm.mapper.model.algorithms.blake.BLAKE2s;
import com.ibm.mapper.model.algorithms.shake.SHAKE;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Locale;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Maps the names of OpenSSL message digests, as {@code EVP_MD_fetch} accepts them, to the model.
 * These are the names and aliases the OpenSSL 3 providers register for each digest, compared
 * without case as OpenSSL compares them.
 *
 * <p>Other names, such as {@code MD5-SHA1}, {@code MDC2}, the {@code KECCAK} digests and {@code
 * SHA2-256/192}, and digests given by their OID are not mapped yet.
 */
public class OpenSslMessageDigestMapper implements IMapper {

    @Nonnull
    @Override
    public Optional<MessageDigest> parse(
            @Nullable final String str, @Nonnull DetectionLocation detectionLocation) {
        if (str == null) {
            return Optional.empty();
        }

        return switch (str.toUpperCase(Locale.ROOT)) {
            case "MD2" -> Optional.of(new MD2(detectionLocation));
            case "MD4" -> Optional.of(new MD4(detectionLocation));
            case "MD5", "SSL3-MD5" -> Optional.of(new MD5(detectionLocation));
            case "SHA1", "SHA-1", "SSL3-SHA1" -> Optional.of(new SHA(detectionLocation));
            case "SHA2-224", "SHA-224", "SHA224" -> Optional.of(new SHA2(224, detectionLocation));
            case "SHA2-256", "SHA-256", "SHA256" -> Optional.of(new SHA2(256, detectionLocation));
            case "SHA2-384", "SHA-384", "SHA384" -> Optional.of(new SHA2(384, detectionLocation));
            case "SHA2-512", "SHA-512", "SHA512" -> Optional.of(new SHA2(512, detectionLocation));
            case "SHA2-512/224", "SHA-512/224", "SHA512-224" ->
                    Optional.of(new SHA2(224, new SHA2(512, detectionLocation), detectionLocation));
            case "SHA2-512/256", "SHA-512/256", "SHA512-256" ->
                    Optional.of(new SHA2(256, new SHA2(512, detectionLocation), detectionLocation));
            case "SHA3-224" -> Optional.of(new SHA3(224, detectionLocation));
            case "SHA3-256" -> Optional.of(new SHA3(256, detectionLocation));
            case "SHA3-384" -> Optional.of(new SHA3(384, detectionLocation));
            case "SHA3-512" -> Optional.of(new SHA3(512, detectionLocation));
            case "SHAKE-128", "SHAKE128" -> Optional.of(new SHAKE(128, detectionLocation));
            case "SHAKE-256", "SHAKE256" -> Optional.of(new SHAKE(256, detectionLocation));
            case "BLAKE2S-256", "BLAKE2S256" ->
                    Optional.of(new BLAKE2s(256, false, detectionLocation));
            case "BLAKE2B-512", "BLAKE2B512" ->
                    Optional.of(new BLAKE2b(512, false, detectionLocation));
            case "RIPEMD-160", "RIPEMD160", "RIPEMD", "RMD160" ->
                    Optional.of(new RIPEMD(160, detectionLocation));
            case "SM3" -> Optional.of(new SM3(detectionLocation));
            case "WHIRLPOOL" -> Optional.of(new Whirlpool(detectionLocation));
            default -> Optional.empty();
        };
    }
}
