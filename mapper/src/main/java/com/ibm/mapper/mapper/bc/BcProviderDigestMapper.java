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
package com.ibm.mapper.mapper.bc;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.INode;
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
import com.ibm.mapper.model.algorithms.gost.GOST341194;
import com.ibm.mapper.model.algorithms.gost.GOSTR341112;
import com.ibm.mapper.model.algorithms.shake.SHAKE;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Maps the nested classes of {@code org.bouncycastle.jcajce.provider.digest}. */
public class BcProviderDigestMapper implements IMapper {

    @Override
    @Nonnull
    public Optional<? extends INode> parse(
            @Nullable String str, @Nonnull DetectionLocation detectionLocation) {
        if (str == null) {
            return Optional.empty();
        }
        return switch (str) {
            case "DSTU7564$Digest256" -> Optional.of(new Kupyna(256, detectionLocation));
            case "DSTU7564$Digest384" -> Optional.of(new Kupyna(384, detectionLocation));
            case "DSTU7564$Digest512" -> Optional.of(new Kupyna(512, detectionLocation));
            case "GOST3411$Digest" -> Optional.of(new GOST341194(detectionLocation));
            case "GOST3411$Digest2012_256" -> Optional.of(new GOSTR341112(256, detectionLocation));
            case "GOST3411$Digest2012_512" -> Optional.of(new GOSTR341112(512, detectionLocation));
            case "Haraka$Digest256" -> Optional.of(new HarakaV2(256, detectionLocation));
            case "Haraka$Digest512" -> Optional.of(new HarakaV2(512, detectionLocation));
            case "Keccak$Digest224" -> Optional.of(new Keccak(224, detectionLocation));
            case "Keccak$Digest256" -> Optional.of(new Keccak(256, detectionLocation));
            case "Keccak$Digest288" -> Optional.of(new Keccak(288, detectionLocation));
            case "Keccak$Digest384" -> Optional.of(new Keccak(384, detectionLocation));
            case "Keccak$Digest512" -> Optional.of(new Keccak(512, detectionLocation));
            case "MD2$Digest" -> Optional.of(new MD2(detectionLocation));
            case "MD4$Digest" -> Optional.of(new MD4(detectionLocation));
            case "MD5$Digest" -> Optional.of(new MD5(detectionLocation));
            case "RIPEMD128$Digest" -> Optional.of(new RIPEMD(128, detectionLocation));
            case "RIPEMD160$Digest" -> Optional.of(new RIPEMD(160, detectionLocation));
            case "RIPEMD256$Digest" -> Optional.of(new RIPEMD(256, detectionLocation));
            case "RIPEMD320$Digest" -> Optional.of(new RIPEMD(320, detectionLocation));
            case "SHA1$Digest" -> Optional.of(new SHA(detectionLocation));
            case "SHA224$Digest" -> Optional.of(new SHA2(224, detectionLocation));
            case "SHA256$Digest" -> Optional.of(new SHA2(256, detectionLocation));
            case "SHA3$Digest224" -> Optional.of(new SHA3(224, detectionLocation));
            case "SHA3$Digest256" -> Optional.of(new SHA3(256, detectionLocation));
            case "SHA3$Digest384" -> Optional.of(new SHA3(384, detectionLocation));
            case "SHA3$Digest512" -> Optional.of(new SHA3(512, detectionLocation));
            case "SHA3$DigestParallelHash128_256" ->
                    Optional.of(new ParallelHash(256, detectionLocation));
            case "SHA3$DigestParallelHash256_512" ->
                    Optional.of(new ParallelHash(512, detectionLocation));
            case "SHA3$DigestShake128_256" -> Optional.of(new SHAKE(128, detectionLocation));
            case "SHA3$DigestShake256_512" -> Optional.of(new SHAKE(256, detectionLocation));
            case "SHA3$DigestTupleHash128_256" ->
                    Optional.of(new TupleHash(128, detectionLocation));
            case "SHA3$DigestTupleHash256_512" ->
                    Optional.of(new TupleHash(256, detectionLocation));
            case "SHA384$Digest" -> Optional.of(new SHA2(384, detectionLocation));
            case "SHA512$Digest" -> Optional.of(new SHA2(512, detectionLocation));
            case "SHA512$DigestT224" ->
                    Optional.of(new SHA2(224, new SHA2(512, detectionLocation), detectionLocation));
            case "SHA512$DigestT256" ->
                    Optional.of(new SHA2(256, new SHA2(512, detectionLocation), detectionLocation));
            case "SM3$Digest" -> Optional.of(new SM3(detectionLocation));
            case "Skein$Digest_1024_1024" -> Optional.of(new Skein(1024, 1024, detectionLocation));
            case "Skein$Digest_1024_384" -> Optional.of(new Skein(1024, 384, detectionLocation));
            case "Skein$Digest_1024_512" -> Optional.of(new Skein(1024, 512, detectionLocation));
            case "Skein$Digest_256_128" -> Optional.of(new Skein(256, 128, detectionLocation));
            case "Skein$Digest_256_160" -> Optional.of(new Skein(256, 160, detectionLocation));
            case "Skein$Digest_256_224" -> Optional.of(new Skein(256, 224, detectionLocation));
            case "Skein$Digest_256_256" -> Optional.of(new Skein(256, 256, detectionLocation));
            case "Skein$Digest_512_128" -> Optional.of(new Skein(512, 128, detectionLocation));
            case "Skein$Digest_512_160" -> Optional.of(new Skein(512, 160, detectionLocation));
            case "Skein$Digest_512_224" -> Optional.of(new Skein(512, 224, detectionLocation));
            case "Skein$Digest_512_256" -> Optional.of(new Skein(512, 256, detectionLocation));
            case "Skein$Digest_512_384" -> Optional.of(new Skein(512, 384, detectionLocation));
            case "Skein$Digest_512_512" -> Optional.of(new Skein(512, 512, detectionLocation));
            case "Tiger$Digest" -> Optional.of(new Tiger(192, detectionLocation));
            case "Whirlpool$Digest" -> Optional.of(new Whirlpool(detectionLocation));
            default -> Optional.empty();
        };
    }
}
