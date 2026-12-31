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
package com.ibm.mapper.mapper.jca;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.algorithms.HarakaV2;
import com.ibm.mapper.model.algorithms.Keccak;
import com.ibm.mapper.model.algorithms.Kupyna;
import com.ibm.mapper.model.algorithms.MD2;
import com.ibm.mapper.model.algorithms.MD4;
import com.ibm.mapper.model.algorithms.MD5;
import com.ibm.mapper.model.algorithms.ParallelHash;
import com.ibm.mapper.model.algorithms.RIPEMD;
import com.ibm.mapper.model.algorithms.SHA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SHA3;
import com.ibm.mapper.model.algorithms.SM3;
import com.ibm.mapper.model.algorithms.Skein;
import com.ibm.mapper.model.algorithms.Tiger;
import com.ibm.mapper.model.algorithms.TupleHash;
import com.ibm.mapper.model.algorithms.Whirlpool;
import com.ibm.mapper.model.algorithms.ascon.AsconHash;
import com.ibm.mapper.model.algorithms.ascon.AsconXof;
import com.ibm.mapper.model.algorithms.blake.BLAKE2b;
import com.ibm.mapper.model.algorithms.blake.BLAKE2s;
import com.ibm.mapper.model.algorithms.blake.BLAKE3;
import com.ibm.mapper.model.algorithms.gost.GOST341194;
import com.ibm.mapper.model.algorithms.gost.GOSTR341112;
import com.ibm.mapper.model.algorithms.shake.SHAKE;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Locale;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public class JcaMessageDigestMapper implements IMapper {

    @Nonnull
    @Override
    public Optional<MessageDigest> parse(
            @Nullable final String str, @Nonnull DetectionLocation detectionLocation) {
        if (str == null) {
            return Optional.empty();
        }

        return switch (str.toUpperCase(Locale.ROOT).trim()) {
            case "MD2" -> Optional.of(new MD2(detectionLocation));
            case "MD5" -> Optional.of(new MD5(detectionLocation));
            case "SHA", "SHA1", "SHA-1" -> Optional.of(new SHA(detectionLocation));
            case "SHA-224", "SHA224" -> Optional.of(new SHA2(224, detectionLocation));
            case "SHA-256", "SHA256" -> Optional.of(new SHA2(256, detectionLocation));
            case "SHA-384", "SHA384" -> Optional.of(new SHA2(384, detectionLocation));
            case "SHA-512", "SHA512" -> Optional.of(new SHA2(512, detectionLocation));
            case "SHA-512/224", "SHA512/224", "SHA-512(224)", "SHA512(224)", "SHA512224" ->
                    Optional.of(new SHA2(224, new SHA2(512, detectionLocation), detectionLocation));
            case "SHA-512/256", "SHA512/256", "SHA-512(256)", "SHA512(256)", "SHA512256" ->
                    Optional.of(new SHA2(256, new SHA2(512, detectionLocation), detectionLocation));
            case "SHA3-224" -> Optional.of(new SHA3(224, detectionLocation));
            case "SHA3-256" -> Optional.of(new SHA3(256, detectionLocation));
            case "SHA3-384" -> Optional.of(new SHA3(384, detectionLocation));
            case "SHA3-512" -> Optional.of(new SHA3(512, detectionLocation));
            case "MD4" -> Optional.of(new MD4(detectionLocation));
            case "RIPEMD128" -> Optional.of(new RIPEMD(128, detectionLocation));
            case "RIPEMD160" -> Optional.of(new RIPEMD(160, detectionLocation));
            case "RIPEMD256" -> Optional.of(new RIPEMD(256, detectionLocation));
            case "RIPEMD320" -> Optional.of(new RIPEMD(320, detectionLocation));
            case "SHAKE128", "SHAKE128-256" -> Optional.of(new SHAKE(128, detectionLocation));
            case "TUPLEHASH128", "TUPLEHASH128-256" ->
                    Optional.of(new TupleHash(128, detectionLocation));
            case "PARALLELHASH128", "PARALLELHASH128-256" ->
                    Optional.of(new ParallelHash(256, detectionLocation));
            case "SHAKE256", "SHAKE256-512" -> Optional.of(new SHAKE(256, detectionLocation));
            case "TUPLEHASH256", "TUPLEHASH256-512" ->
                    Optional.of(new TupleHash(256, detectionLocation));
            case "PARALLELHASH256", "PARALLELHASH256-512" ->
                    Optional.of(new ParallelHash(512, detectionLocation));
            case "KECCAK-224" -> Optional.of(new Keccak(224, detectionLocation));
            case "KECCAK-256" -> Optional.of(new Keccak(256, detectionLocation));
            case "KECCAK-288" -> Optional.of(new Keccak(288, detectionLocation));
            case "KECCAK-384" -> Optional.of(new Keccak(384, detectionLocation));
            case "KECCAK-512" -> Optional.of(new Keccak(512, detectionLocation));
            case "BLAKE2B-160" -> Optional.of(new BLAKE2b(160, false, detectionLocation));
            case "BLAKE2B-256" -> Optional.of(new BLAKE2b(256, false, detectionLocation));
            case "BLAKE2B-384" -> Optional.of(new BLAKE2b(384, false, detectionLocation));
            case "BLAKE2B-512" -> Optional.of(new BLAKE2b(512, false, detectionLocation));
            case "BLAKE2S-128" -> Optional.of(new BLAKE2s(128, false, detectionLocation));
            case "BLAKE2S-160" -> Optional.of(new BLAKE2s(160, false, detectionLocation));
            case "BLAKE2S-224" -> Optional.of(new BLAKE2s(224, false, detectionLocation));
            case "BLAKE2S-256" -> Optional.of(new BLAKE2s(256, false, detectionLocation));
            case "BLAKE3-256" -> Optional.of(new BLAKE3(256, detectionLocation));
            case "ASCON-HASH256" -> Optional.of(new AsconHash(detectionLocation));
            case "ASCON-XOF128" -> Optional.of(new AsconXof(detectionLocation));
            case "DSTU7564-256" -> Optional.of(new Kupyna(256, detectionLocation));
            case "DSTU7564-384" -> Optional.of(new Kupyna(384, detectionLocation));
            case "DSTU7564-512" -> Optional.of(new Kupyna(512, detectionLocation));
            // "GOST" is also a digest name, but it names a cipher too.
            case "GOST3411", "GOST-3411" -> Optional.of(new GOST341194(detectionLocation));
            case "GOST3411-2012-256", "GOST-3411-2012-256", "GOST-2012-256" ->
                    Optional.of(new GOSTR341112(256, detectionLocation));
            case "GOST3411-2012-512", "GOST-3411-2012-512", "GOST-2012-512" ->
                    Optional.of(new GOSTR341112(512, detectionLocation));
            case "HARAKA-256" -> Optional.of(new HarakaV2(256, detectionLocation));
            case "HARAKA-512" -> Optional.of(new HarakaV2(512, detectionLocation));
            case "SM3" -> Optional.of(new SM3(detectionLocation));
            case "TIGER" -> Optional.of(new Tiger(192, detectionLocation));
            case "WHIRLPOOL" -> Optional.of(new Whirlpool(detectionLocation));
            case "SKEIN-1024-1024" -> Optional.of(new Skein(1024, 1024, detectionLocation));
            case "SKEIN-1024-384" -> Optional.of(new Skein(1024, 384, detectionLocation));
            case "SKEIN-1024-512" -> Optional.of(new Skein(1024, 512, detectionLocation));
            case "SKEIN-256-128" -> Optional.of(new Skein(256, 128, detectionLocation));
            case "SKEIN-256-160" -> Optional.of(new Skein(256, 160, detectionLocation));
            case "SKEIN-256-224" -> Optional.of(new Skein(256, 224, detectionLocation));
            case "SKEIN-256-256" -> Optional.of(new Skein(256, 256, detectionLocation));
            case "SKEIN-512-128" -> Optional.of(new Skein(512, 128, detectionLocation));
            case "SKEIN-512-160" -> Optional.of(new Skein(512, 160, detectionLocation));
            case "SKEIN-512-224" -> Optional.of(new Skein(512, 224, detectionLocation));
            case "SKEIN-512-256" -> Optional.of(new Skein(512, 256, detectionLocation));
            case "SKEIN-512-384" -> Optional.of(new Skein(512, 384, detectionLocation));
            case "SKEIN-512-512" -> Optional.of(new Skein(512, 512, detectionLocation));
            default -> Optional.empty();
        };
    }
}
