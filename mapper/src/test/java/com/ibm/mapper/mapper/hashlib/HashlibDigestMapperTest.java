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

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class HashlibDigestMapperTest {
    private final HashlibDigestMapper mapper = new HashlibDigestMapper();
    private final DetectionLocation location =
            new DetectionLocation("example.py", 1, 0, List.of("new"), "python");

    @ParameterizedTest
    @CsvSource({
        "sha3_256, SHA3-256",
        "shake_128, SHAKE128",
        "sha512_224, SHA-512/224",
        "sha512_256, SHA-512/256",
        "SHA512_256, SHA-512/256",
        "blake2b, BLAKE2b",
        "blake2s, BLAKE2s",
        "SHA-384, SHA-384",
        "SHA3-512, SHA3-512",
        "ripemd160, RIPEMD-160",
        "sm3, SM3",
        "cSHAKE128, cSHAKE128",
        "cshake256, cSHAKE256"
    })
    void mapsPythonAndProviderNames(String name, String expected) {
        MessageDigest digest = mapper.parse(name, location).orElseThrow();
        assertThat(digest.asString()).isEqualTo(expected);
        assertThat(digest.getDetectionContext()).isEqualTo(location);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(
            strings = {
                "TupleHash128",
                "KangarooTwelve",
                "keccak",
                "sha_256",
                "256",
                "unknown",
                "SHA3_256",
                "SHAKE_128",
                "BLAKE2b"
            })
    void ignoresUnrecognizedNames(String name) {
        assertThat(mapper.parse(name, location)).isEmpty();
    }
}
