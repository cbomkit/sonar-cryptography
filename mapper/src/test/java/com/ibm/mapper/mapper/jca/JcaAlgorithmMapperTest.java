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

import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.Mac;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PasswordBasedEncryption;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.PseudorandomNumberGenerator;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.StreamCipher;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class JcaAlgorithmMapperTest {

    @ParameterizedTest
    @CsvSource({"ML-KEM,", "ML-KEM-768,768", "ML-DSA,", "ML-DSA-65,65"})
    void usesOnlyTheParameterSetNamedInTheAlgorithm(String name, String parameterSet) {
        // Parse the family name or an explicit parameter set.
        final DetectionLocation location =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        final INode algorithm = new JcaAlgorithmMapper().parse(name, location).orElseThrow();

        // A bare family name leaves the parameter set open.
        assertThat(algorithm.asString()).isEqualTo(name);
        assertThat(algorithm.hasChildOfType(ParameterSetIdentifier.class).map(INode::asString))
                .isEqualTo(Optional.ofNullable(parameterSet));
    }

    @ParameterizedTest
    @CsvSource({
        "2.16.840.1.101.3.4.4.1, 512",
        "2.16.840.1.101.3.4.4.2, 768",
        "2.16.840.1.101.3.4.4.3, 1024"
    })
    void resolvesMlKemParameterSetsFromProviderAliases(String oid, String parameterSet) {
        final DetectionLocation location =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        for (String name : List.of(oid, "OID." + oid)) {
            final INode algorithm = new JcaAlgorithmMapper().parse(name, location).orElseThrow();
            assertThat(algorithm).isInstanceOf(KeyEncapsulationMechanism.class);
            assertThat(algorithm.asString()).isEqualTo("ML-KEM-" + parameterSet);
            assertThat(algorithm.hasChildOfType(ParameterSetIdentifier.class))
                    .map(INode::asString)
                    .contains(parameterSet);
            assertSameNode(algorithm, new JcaKemMapper().parse(name, location).orElseThrow());
        }
    }

    @ParameterizedTest
    @CsvSource({
        "ML-DSA-44, 2.16.840.1.101.3.4.3.17",
        "ML-DSA-65, 2.16.840.1.101.3.4.3.18",
        "ML-DSA-87, 2.16.840.1.101.3.4.3.19"
    })
    void resolvesMlDsaParameterSetsFromOids(String name, String oid) {
        final DetectionLocation location =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        final INode byName = new JcaAlgorithmMapper().parse(name, location).orElseThrow();
        for (String alias : List.of(oid, "OID." + oid)) {
            final INode algorithm = new JcaAlgorithmMapper().parse(alias, location).orElseThrow();
            assertThat(algorithm).isExactlyInstanceOf(MLDSA.class);
            assertSameNode(algorithm, byName);
        }
    }

    @ParameterizedTest
    @CsvSource({
        "SLH-DSA, SLH-DSA, SLH-DSA",
        "SLH-DSA-SHA2-128s, SLH-DSA-SHA2-128S, 2.16.840.1.101.3.4.3.20",
        "SLH-DSA-SHA2-128f, slh-dsa-sha2-128f, 2.16.840.1.101.3.4.3.21",
        "SLH-DSA-SHA2-192s, SLH-DSA-SHA2-192S, 2.16.840.1.101.3.4.3.22",
        "SLH-DSA-SHA2-192f, SLH-DSA-SHA2-192F, 2.16.840.1.101.3.4.3.23",
        "SLH-DSA-SHA2-256s, SLH-DSA-SHA2-256S, 2.16.840.1.101.3.4.3.24",
        "SLH-DSA-SHA2-256f, SLH-DSA-SHA2-256F, 2.16.840.1.101.3.4.3.25",
        "SLH-DSA-SHAKE-128s, SLH-DSA-SHAKE-128S, 2.16.840.1.101.3.4.3.26",
        "SLH-DSA-SHAKE-128f, SLH-DSA-SHAKE-128F, 2.16.840.1.101.3.4.3.27",
        "SLH-DSA-SHAKE-192s, SLH-DSA-SHAKE-192S, 2.16.840.1.101.3.4.3.28",
        "SLH-DSA-SHAKE-192f, SLH-DSA-SHAKE-192F, 2.16.840.1.101.3.4.3.29",
        "SLH-DSA-SHAKE-256s, SLH-DSA-SHAKE-256S, 2.16.840.1.101.3.4.3.30",
        "SLH-DSA-SHAKE-256f, SLH-DSA-SHAKE-256F, 2.16.840.1.101.3.4.3.31",
        "HashSLH-DSA-SHA2-128s-SHA-256, SLH-DSA-SHA2-128S-WITH-SHA256, 2.16.840.1.101.3.4.3.35",
        "HashSLH-DSA-SHA2-256f-SHA-512, SLH-DSA-SHA2-256F-WITH-SHA512, 2.16.840.1.101.3.4.3.40",
        "HashSLH-DSA-SHAKE-128f-SHAKE128, SLH-DSA-SHAKE-128F-WITH-SHAKE128, 2.16.840.1.101.3.4.3.42",
        "HashSLH-DSA-SHAKE-256f-SHAKE256, SLH-DSA-SHAKE-256F-WITH-SHAKE256, 2.16.840.1.101.3.4.3.46"
    })
    void resolvesSlhDsaFromNamesAndOidsAsTheSignatureMapperDoes(
            String expected, String name, String oid) {
        final DetectionLocation location =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        final List<String> aliases =
                name.equals(oid) ? List.of(name) : List.of(name, oid, "OID." + oid);
        for (String alias : aliases) {
            final INode algorithm = new JcaAlgorithmMapper().parse(alias, location).orElseThrow();
            assertThat(algorithm).as(alias).isInstanceOf(SPHINCSPlus.class);
            assertThat(algorithm.is(Signature.class)).as(alias).isTrue();
            assertThat(algorithm.asString()).as(alias).isEqualTo(expected);
            assertThat(algorithm instanceof HashSLHDSA)
                    .as(alias)
                    .isEqualTo(expected.startsWith("HashSLH-DSA"));
            assertSameNode(
                    algorithm, new JcaSignatureMapper().parse(alias, location).orElseThrow());
        }
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "2.16.840.1.101.3.4.3.99",
                "OID.2.16.840.1.101.3.4.3.99",
                "2.16.840.1.101.3.4.4.9",
                "SLH-DSA-SHA2-128S-WITH-SHA512"
            })
    void leavesUnassignedIdentifiersUnknown(String name) {
        final DetectionLocation location =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        final INode algorithm = new JcaAlgorithmMapper().parse(name, location).orElseThrow();
        assertThat(algorithm.is(Unknown.class)).isTrue();
        assertThat(algorithm).isNotInstanceOf(SPHINCSPlus.class).isNotInstanceOf(MLDSA.class);
        assertThat(algorithm.asString()).isEqualTo(name);
        assertThat(algorithm.hasChildOfType(ParameterSetIdentifier.class)).isEmpty();
    }

    private static void assertSameNode(INode actual, INode expected) {
        assertThat(actual.getClass()).isEqualTo(expected.getClass());
        assertThat(actual.getKind()).isEqualTo(expected.getKind());
        assertThat(actual.asString()).isEqualTo(expected.asString());
        assertThat(actual.getChildren().keySet()).isEqualTo(expected.getChildren().keySet());
        for (var child : expected.getChildren().entrySet()) {
            assertThat(actual.getChildren().get(child.getKey()).asString())
                    .isEqualTo(child.getValue().asString());
        }
    }

    @Test
    void blockCipher() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaAlgorithmMapper jcaAlgorithmMapper = new JcaAlgorithmMapper();
        Optional<? extends INode> assetOptional =
                jcaAlgorithmMapper.parse("AES/CFB8/NoPadding", testDetectionLocation);
        assertThat(assetOptional).isPresent();
        assertThat(assetOptional.get().is(BlockCipher.class)).isTrue();
    }

    @Test
    void streamCipher() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaAlgorithmMapper jcaAlgorithmMapper = new JcaAlgorithmMapper();
        Optional<? extends INode> assetOptional =
                jcaAlgorithmMapper.parse("ChaCha20/NONE/NoPadding", testDetectionLocation);
        assertThat(assetOptional).isPresent();
        assertThat(assetOptional.get().is(StreamCipher.class)).isTrue();
    }

    @Test
    void aeCipher() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaAlgorithmMapper jcaAlgorithmMapper = new JcaAlgorithmMapper();
        Optional<? extends INode> assetOptional =
                jcaAlgorithmMapper.parse("AES/GCM/NoPadding", testDetectionLocation);
        assertThat(assetOptional).isPresent();
        assertThat(assetOptional.get().is(BlockCipher.class)).isTrue();
    }

    @Test
    void keyAgreement() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaAlgorithmMapper jcaAlgorithmMapper = new JcaAlgorithmMapper();
        Optional<? extends INode> assetOptional =
                jcaAlgorithmMapper.parse("X448", testDetectionLocation);
        assertThat(assetOptional).isPresent();
        assertThat(assetOptional.get().is(KeyAgreement.class)).isTrue();
    }

    @Test
    void mac() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaAlgorithmMapper jcaAlgorithmMapper = new JcaAlgorithmMapper();
        Optional<? extends INode> assetOptional =
                jcaAlgorithmMapper.parse("HmacSHA512/224", testDetectionLocation);
        assertThat(assetOptional).isPresent();
        assertThat(assetOptional.get().is(Mac.class)).isTrue();
    }

    @Test
    void digest() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaAlgorithmMapper jcaAlgorithmMapper = new JcaAlgorithmMapper();
        Optional<? extends INode> assetOptional =
                jcaAlgorithmMapper.parse("SHA-512/224", testDetectionLocation);
        assertThat(assetOptional).isPresent();
        assertThat(assetOptional.get().is(MessageDigest.class)).isTrue();
    }

    @Test
    void pbe() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaAlgorithmMapper jcaAlgorithmMapper = new JcaAlgorithmMapper();
        Optional<? extends INode> assetOptional =
                jcaAlgorithmMapper.parse("PBEWithHmacSHA256AndAES", testDetectionLocation);
        assertThat(assetOptional).isPresent();
        assertThat(assetOptional.get().is(PasswordBasedEncryption.class)).isTrue();
    }

    @Test
    void pbkdf() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaAlgorithmMapper jcaAlgorithmMapper = new JcaAlgorithmMapper();
        Optional<? extends INode> assetOptional =
                jcaAlgorithmMapper.parse("PBKDF2WithHmacSHA256", testDetectionLocation);
        assertThat(assetOptional).isPresent();
        assertThat(assetOptional.get().is(PasswordBasedKeyDerivationFunction.class)).isTrue();
    }

    @Test
    void prng() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaAlgorithmMapper jcaAlgorithmMapper = new JcaAlgorithmMapper();
        Optional<? extends INode> assetOptional =
                jcaAlgorithmMapper.parse("SHA1PRNG", testDetectionLocation);
        assertThat(assetOptional).isPresent();
        assertThat(assetOptional.get().is(PseudorandomNumberGenerator.class)).isTrue();
    }

    @Test
    void signature() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaAlgorithmMapper jcaAlgorithmMapper = new JcaAlgorithmMapper();
        Optional<? extends INode> assetOptional =
                jcaAlgorithmMapper.parse("SHA384withDSA", testDetectionLocation);
        assertThat(assetOptional).isPresent();
        assertThat(assetOptional.get().is(Signature.class)).isTrue();
    }
}
