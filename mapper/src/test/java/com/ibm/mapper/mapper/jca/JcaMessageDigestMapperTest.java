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

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.DigestSize;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class JcaMessageDigestMapperTest {

    @Test
    void base() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaMessageDigestMapper jcaMessageDigestMapper = new JcaMessageDigestMapper();
        Optional<MessageDigest> messageDigestOptional =
                jcaMessageDigestMapper.parse("SHA3-224", testDetectionLocation);

        assertThat(messageDigestOptional).isPresent();
        assertThat(messageDigestOptional.get().getName()).isEqualTo("SHA3-224");
        assertThat(messageDigestOptional.get().getDigestSize()).isPresent();
        assertThat(messageDigestOptional.get().getDigestSize().get().getValue()).isEqualTo(224);
    }

    @Test
    void complex() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaMessageDigestMapper jcaMessageDigestMapper = new JcaMessageDigestMapper();
        Optional<MessageDigest> messageDigestOptional =
                jcaMessageDigestMapper.parse("SHA-512/224", testDetectionLocation);
        assertThat(messageDigestOptional).isPresent();

        MessageDigest messageDigest = messageDigestOptional.get();
        assertThat(messageDigest.getName()).isEqualTo("SHA-512/224");
        assertThat(messageDigest.getDigestSize()).isPresent();
        assertThat(messageDigest.getDigestSize().get().getValue()).isEqualTo(224);
        assertThat(messageDigest.hasChildren()).isTrue();

        Map<Class<? extends INode>, INode> children = messageDigest.getChildren();
        assertThat(children).hasSize(2);
    }

    /** The names the Bouncy Castle provider registers. The size is empty if the model has none. */
    @ParameterizedTest
    @CsvSource({
        "MD4, MD4, 128",
        "RIPEMD128, RIPEMD-128, 128",
        "RIPEMD160, RIPEMD-160, 160",
        "RIPEMD256, RIPEMD-256, 256",
        "RIPEMD320, RIPEMD-320, 320",
        "SHA-512(224), SHA-512/224, 224",
        "SHA512(224), SHA-512/224, 224",
        "SHA512224, SHA-512/224, 224",
        "SHA-512(256), SHA-512/256, 256",
        "SHA512(256), SHA-512/256, 256",
        "SHA512256, SHA-512/256, 256",
        "SHAKE128, SHAKE128, ",
        "SHAKE128-256, SHAKE128, ",
        "TUPLEHASH128, TupleHash128, ",
        "TUPLEHASH128-256, TupleHash128, ",
        "PARALLELHASH128, ParallelHash, 256",
        "PARALLELHASH128-256, ParallelHash, 256",
        "SHAKE256, SHAKE256, ",
        "SHAKE256-512, SHAKE256, ",
        "TUPLEHASH256, TupleHash256, ",
        "TUPLEHASH256-512, TupleHash256, ",
        "PARALLELHASH256, ParallelHash, 512",
        "PARALLELHASH256-512, ParallelHash, 512",
        "KECCAK-224, Keccak-224, 224",
        "KECCAK-256, Keccak-256, 256",
        "KECCAK-288, Keccak-288, 288",
        "KECCAK-384, Keccak-384, 384",
        "KECCAK-512, Keccak-512, 512",
        "BLAKE2B-160, BLAKE2b-160, 160",
        "BLAKE2B-256, BLAKE2b-256, 256",
        "BLAKE2B-384, BLAKE2b-384, 384",
        "BLAKE2B-512, BLAKE2b-512, 512",
        "BLAKE2S-128, BLAKE2s-128, 128",
        "BLAKE2S-160, BLAKE2s-160, 160",
        "BLAKE2S-224, BLAKE2s-224, 224",
        "BLAKE2S-256, BLAKE2s-256, 256",
        "BLAKE3-256, BLAKE3, 256",
        "ASCON-HASH256, Ascon-Hash256, 256",
        "ASCON-XOF128, Ascon-XOF128, ",
        "DSTU7564-256, Kupyna-256, 256",
        "DSTU7564-384, Kupyna-384, 384",
        "DSTU7564-512, Kupyna-512, 512",
        "GOST3411, GOST341194, 256",
        "GOST-3411, GOST341194, 256",
        "GOST3411-2012-256, GOSTR341112, 256",
        "GOST-3411-2012-256, GOSTR341112, 256",
        "GOST-2012-256, GOSTR341112, 256",
        "GOST3411-2012-512, GOSTR341112, 512",
        "GOST-3411-2012-512, GOSTR341112, 512",
        "GOST-2012-512, GOSTR341112, 512",
        "HARAKA-256, Haraka-256 v2, 256",
        "HARAKA-512, Haraka-512 v2, 256",
        "SM3, SM3, 256",
        "Tiger, Tiger, 192",
        "WHIRLPOOL, Whirlpool, 512",
        "Skein-1024-1024, Skein, 1024",
        "Skein-1024-384, Skein, 384",
        "Skein-1024-512, Skein, 512",
        "Skein-256-128, Skein, 128",
        "Skein-256-160, Skein, 160",
        "Skein-256-224, Skein, 224",
        "Skein-256-256, Skein, 256",
        "Skein-512-128, Skein, 128",
        "Skein-512-160, Skein, 160",
        "Skein-512-224, Skein, 224",
        "Skein-512-256, Skein, 256",
        "Skein-512-384, Skein, 384",
        "Skein-512-512, Skein, 512"
    })
    void bouncyCastleNames(String jcaName, String expectedName, Integer digestSize) {
        for (String name : List.of(jcaName, jcaName.toLowerCase(Locale.ROOT))) {
            final MessageDigest digest = parse(name).orElseThrow();
            assertThat(digest.asString()).isEqualTo(expectedName);
            assertThat(digest.getDigestSize().map(DigestSize::getValue))
                    .isEqualTo(Optional.ofNullable(digestSize));
        }
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "Skein-1024-1024",
                "Skein-1024-384",
                "Skein-1024-512",
                "Skein-256-128",
                "Skein-256-160",
                "Skein-256-224",
                "Skein-256-256",
                "Skein-512-128",
                "Skein-512-160",
                "Skein-512-224",
                "Skein-512-256",
                "Skein-512-384",
                "Skein-512-512"
            })
    void skeinStateSize(String name) {
        final Integer stateSize = Integer.valueOf(name.split("-")[1]);
        assertThat(parse(name).orElseThrow().getBlockSize().map(BlockSize::getValue))
                .contains(stateSize);
    }

    @ParameterizedTest
    @ValueSource(strings = {"Skein-512-256", "ripemd160", "tiger", "whirlpool"})
    void namesDoNotDependOnTheLocale(String name) {
        final Locale defaultLocale = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("tr"));
            assertThat(parse(name)).isPresent();
        } finally {
            Locale.setDefault(defaultLocale);
        }
    }

    /** Bouncy Castle also registers "GOST" as a cipher, so it does not identify a digest. */
    @ParameterizedTest
    @ValueSource(strings = {"GOST", "KECCAK", "KECCAK-255", "BLAKE2B", "Skein-256-512", "SHAKE"})
    void otherNames(String name) {
        assertThat(parse(name)).isEmpty();
    }

    private static Optional<MessageDigest> parse(String name) {
        return new JcaMessageDigestMapper()
                .parse(name, new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk"));
    }
}
