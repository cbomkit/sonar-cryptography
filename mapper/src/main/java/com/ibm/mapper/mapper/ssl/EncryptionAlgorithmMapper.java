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
package com.ibm.mapper.mapper.ssl;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.Aria;
import com.ibm.mapper.model.algorithms.Camellia;
import com.ibm.mapper.model.algorithms.ChaCha20Poly1305;
import com.ibm.mapper.model.algorithms.DES;
import com.ibm.mapper.model.algorithms.HMAC;
import com.ibm.mapper.model.algorithms.IDEA;
import com.ibm.mapper.model.algorithms.RC2;
import com.ibm.mapper.model.algorithms.RC4;
import com.ibm.mapper.model.algorithms.SM4;
import com.ibm.mapper.model.algorithms.Skipjack;
import com.ibm.mapper.model.algorithms.TripleDES;
import com.ibm.mapper.model.algorithms.gost.GOST28147;
import com.ibm.mapper.model.algorithms.gost.GOSTR34122015;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.mode.CCM;
import com.ibm.mapper.model.mode.CNT;
import com.ibm.mapper.model.mode.CTR;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.mode.MGM;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public final class EncryptionAlgorithmMapper implements IMapper {

    /** How to report the suite's hash, if the catalog supplies one. */
    enum HashRole {
        RECORD_HMAC,
        DIGEST,
        UNKNOWN
    }

    record Encryption(@Nonnull Optional<Algorithm> algorithm, @Nonnull HashRole hashRole) {
        @Nonnull
        INode mapHash(@Nonnull MessageDigest hash) {
            // Preserve a known digest when the encryption label is missing or unfamiliar.
            return switch (hashRole) {
                case RECORD_HMAC -> new HMAC(hash);
                case DIGEST, UNKNOWN -> hash;
            };
        }
    }

    @Nonnull
    @Override
    public Optional<? extends Algorithm> parse(
            @Nullable String str, @Nonnull DetectionLocation detectionLocation) {
        return forSuite(str, detectionLocation).algorithm();
    }

    @Nonnull
    private static Encryption withRecordHmac(@Nonnull Algorithm algorithm) {
        return new Encryption(Optional.of(algorithm), HashRole.RECORD_HMAC);
    }

    @Nonnull
    private static Encryption withDigest(@Nonnull Algorithm algorithm) {
        return new Encryption(Optional.of(algorithm), HashRole.DIGEST);
    }

    @Nonnull
    static Encryption forSuite(@Nullable String str, @Nonnull DetectionLocation detectionLocation) {
        return switch (str) {
            // NULL is an explicit cipher label. A suite with no hash still emits no MAC.
            case "NULL" -> new Encryption(Optional.empty(), HashRole.RECORD_HMAC);
            case "AES 128 CCM 8" ->
                    withDigest(new AES(128, new CCM(8, detectionLocation), detectionLocation));
            case "AES 128 CCM" ->
                    withDigest(new AES(128, new CCM(detectionLocation), detectionLocation));
            case "AES 128 GCM" ->
                    withDigest(new AES(128, new GCM(detectionLocation), detectionLocation));
            case "AES 128 CBC" ->
                    withRecordHmac(new AES(128, new CBC(detectionLocation), detectionLocation));
            case "AES 256 CCM 8" ->
                    withDigest(new AES(256, new CCM(8, detectionLocation), detectionLocation));
            case "AES 256 CCM" ->
                    withDigest(new AES(256, new CCM(detectionLocation), detectionLocation));
            case "AES 256 GCM" ->
                    withDigest(new AES(256, new GCM(detectionLocation), detectionLocation));
            case "AES 256 CBC" ->
                    withRecordHmac(new AES(256, new CBC(detectionLocation), detectionLocation));
            case "CHACHA20 POLY1305" -> withDigest(new ChaCha20Poly1305(detectionLocation));
            case "RC4 40" -> withRecordHmac(new RC4(40, detectionLocation));
            case "RC4 128" -> withRecordHmac(new RC4(128, detectionLocation));
            case "RC2 CBC 40" ->
                    withRecordHmac(new RC2(40, new CBC(detectionLocation), detectionLocation));
            case "DES40 CBC", "DES CBC 40" -> withRecordHmac(new DES(40, detectionLocation));
            case "DES CBC" ->
                    withRecordHmac(new DES(new CBC(detectionLocation), detectionLocation));
            case "3DES EDE CBC" ->
                    withRecordHmac(new TripleDES(new CBC(detectionLocation), detectionLocation));
            case "ARIA 128 CBC" ->
                    withRecordHmac(new Aria(128, new CBC(detectionLocation), detectionLocation));
            case "ARIA 128 GCM" ->
                    withDigest(new Aria(128, new GCM(detectionLocation), detectionLocation));
            case "ARIA 256 CBC" ->
                    withRecordHmac(new Aria(256, new CBC(detectionLocation), detectionLocation));
            case "ARIA 256 GCM" ->
                    withDigest(new Aria(256, new GCM(detectionLocation), detectionLocation));
            case "CAMELLIA 128 CBC" ->
                    withRecordHmac(
                            new Camellia(128, new CBC(detectionLocation), detectionLocation));
            case "CAMELLIA 128 GCM" ->
                    withDigest(new Camellia(128, new GCM(detectionLocation), detectionLocation));
            case "CAMELLIA 256 CBC" ->
                    withRecordHmac(
                            new Camellia(256, new CBC(detectionLocation), detectionLocation));
            case "CAMELLIA 256 GCM" ->
                    withDigest(new Camellia(256, new GCM(detectionLocation), detectionLocation));
            case "SEED CBC" ->
                    withRecordHmac(new Skipjack(new CBC(detectionLocation), detectionLocation));
            // IMIT and OMAC use their own record MACs. The GOST hash stays separate.
            case "28147 CNT" ->
                    withDigest(new GOST28147(new CNT(detectionLocation), detectionLocation));
            case "MAGMA CTR" ->
                    withDigest(new GOST28147(new CTR(detectionLocation), detectionLocation));
            case "MAGMA MGM L", "MAGMA MGM S" ->
                    withDigest(new GOST28147(new MGM(detectionLocation), detectionLocation));
            case "KUZNYECHIK CTR" ->
                    withDigest(new GOSTR34122015(new CTR(detectionLocation), detectionLocation));
            case "KUZNYECHIK MGM L", "KUZNYECHIK MGM S" ->
                    withDigest(new GOSTR34122015(new MGM(detectionLocation), detectionLocation));
            case "IDEA CBC" ->
                    withRecordHmac(new IDEA(new CBC(detectionLocation), detectionLocation));
            case "SM4 CCM" -> withDigest(new SM4(new CCM(detectionLocation), detectionLocation));
            case "SM4 GCM" -> withDigest(new SM4(new GCM(detectionLocation), detectionLocation));
            case null, default -> new Encryption(Optional.empty(), HashRole.UNKNOWN);
        };
    }
}
