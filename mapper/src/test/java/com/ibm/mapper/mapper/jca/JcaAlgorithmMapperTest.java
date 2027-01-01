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
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PasswordBasedEncryption;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.PseudorandomNumberGenerator;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.StreamCipher;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.algorithms.ElGamal;
import com.ibm.mapper.model.algorithms.HashMLDSA;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.model.algorithms.XWing;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class JcaAlgorithmMapperTest {

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "\t\n"})
    void ignoresBlankNames(String name) {
        assertThat(new JcaAlgorithmMapper().parse(name, new DetectionLocation("Example.java")))
                .isEmpty();
    }

    @ParameterizedTest
    @CsvSource({
        "1.2.840.10040.4.1, DSA",
        "1.2.840.10046.2.1, FFDH",
        "1.2.840.113549.1.3.1, FFDH",
        "1.3.14.7.2.1.1, ElGamal",
        "1.3.132.1.12, ECDH",
        "2.5.8.1.1, RSA"
    })
    void keyIdentifiersDoNotNameIssuerSignatures(String oid, String name) {
        final DetectionLocation location = new DetectionLocation("key.der");
        for (String alias : List.of(oid, "OID." + oid, "oid." + oid)) {
            final INode key = new JcaAlgorithmMapper().parse(alias, location).orElseThrow();
            assertThat(key.asString()).as(alias).isEqualTo(name);
            assertThat(key.hasChildOfType(Oid.class)).map(INode::asString).contains(oid);
            assertThat(new JcaSignatureMapper().parse(alias, location)).as(alias).isEmpty();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"ElGamal", "ELGAMAL", "1.3.14.7.2.1.1", "OID.1.3.14.7.2.1.1"})
    void resolvesElGamalAsPublicKeyEncryption(String identifier) {
        final DetectionLocation location = new DetectionLocation("key.asc", 1);
        final INode algorithm = new JcaAlgorithmMapper().parse(identifier, location).orElseThrow();
        assertThat(algorithm).isInstanceOf(ElGamal.class);
        assertThat(algorithm.getKind()).isEqualTo(PublicKeyEncryption.class);
        assertThat(algorithm.asString()).isEqualTo("ElGamal");
        assertSameNode(algorithm, new JcaCipherMapper().parse(identifier, location).orElseThrow());
    }

    @Test
    void ordinaryRsaKeysKeepTheRsaEncryptionOid() {
        final INode rsa =
                new JcaAlgorithmMapper()
                        .parse("RSA", new DetectionLocation("key.der"))
                        .orElseThrow();
        assertThat(rsa.getKind()).isEqualTo(PublicKeyEncryption.class);
        assertThat(rsa.asString()).isEqualTo("RSA");
        assertThat(rsa.hasChildOfType(Oid.class))
                .map(INode::asString)
                .contains("1.2.840.113549.1.1.1");
    }

    @ParameterizedTest
    @CsvSource({"SHA256withDSA, DSA-SHA-256", "SHA256withRSA, RSA-PKCS1-1.5-SHA-256"})
    void keepsTheDigestOnClassicalSignatures(String name, String expected) {
        final DetectionLocation location = new DetectionLocation("cert.pem");
        final INode signature = new JcaAlgorithmMapper().parse(name, location).orElseThrow();
        assertThat(signature.getKind()).isEqualTo(Signature.class);
        assertThat(signature.asString()).isEqualTo(expected);
        assertSameNode(signature, new JcaSignatureMapper().parse(name, location).orElseThrow());
    }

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
    @ValueSource(
            strings = {
                "X-Wing",
                "X-WING",
                "XWing",
                "XWING",
                "1.3.6.1.4.1.62253.25722",
                "OID.1.3.6.1.4.1.62253.25722"
            })
    void resolvesXWingFromItsProviderNames(String name) {
        final DetectionLocation location =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        final INode algorithm = new JcaAlgorithmMapper().parse(name, location).orElseThrow();
        assertThat(algorithm).isInstanceOf(XWing.class);
        assertThat(algorithm.is(KeyEncapsulationMechanism.class)).isTrue();
        assertThat(algorithm.asString()).isEqualTo("X-Wing");
        assertThat(algorithm.hasChildOfType(Oid.class))
                .map(INode::asString)
                .contains("1.3.6.1.4.1.62253.25722");
        assertSameNode(algorithm, new JcaKemMapper().parse(name, location).orElseThrow());
    }

    @ParameterizedTest
    @CsvSource({
        "ML-DSA, ML-DSA, ML-DSA",
        "ML-DSA, MLDSA, MLDSA",
        "ML-DSA-44, ML-DSA-44, 2.16.840.1.101.3.4.3.17",
        "ML-DSA-65, ML-DSA-65, 2.16.840.1.101.3.4.3.18",
        "ML-DSA-87, ML-DSA-87, 2.16.840.1.101.3.4.3.19",
        "HashML-DSA, HASH-ML-DSA, HASH-ML-DSA",
        "HashML-DSA-SHA-512, SHA512WITHMLDSA, SHA512WITHMLDSA",
        "HashML-DSA-44-SHA-512, ML-DSA-44-WITH-SHA512, 2.16.840.1.101.3.4.3.32",
        "HashML-DSA-65-SHA-512, SHA512WITHMLDSA65, 2.16.840.1.101.3.4.3.33",
        "HashML-DSA-87-SHA-512, ML-DSA-87-WITH-SHA512, 2.16.840.1.101.3.4.3.34",
        "SLH-DSA, SLH-DSA, SLH-DSA",
        "SLH-DSA, SLHDSA, SLHDSA",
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
        "HashSLH-DSA, HASH-SLH-DSA, HASH-SLH-DSA",
        "HashSLH-DSA, HASHWITHSLHDSA, HASHWITHSLHDSA",
        "HashSLH-DSA-SHA2-128s-SHA-256, SLH-DSA-SHA2-128S-WITH-SHA256, 2.16.840.1.101.3.4.3.35",
        "HashSLH-DSA-SHA2-128f-SHA-256, SLH-DSA-SHA2-128F-WITH-SHA256, 2.16.840.1.101.3.4.3.36",
        "HashSLH-DSA-SHA2-192s-SHA-512, SLH-DSA-SHA2-192S-WITH-SHA512, 2.16.840.1.101.3.4.3.37",
        "HashSLH-DSA-SHA2-192f-SHA-512, SLH-DSA-SHA2-192F-WITH-SHA512, 2.16.840.1.101.3.4.3.38",
        "HashSLH-DSA-SHA2-256s-SHA-512, SLH-DSA-SHA2-256S-WITH-SHA512, 2.16.840.1.101.3.4.3.39",
        "HashSLH-DSA-SHA2-256f-SHA-512, SLH-DSA-SHA2-256F-WITH-SHA512, 2.16.840.1.101.3.4.3.40",
        "HashSLH-DSA-SHAKE-128s-SHAKE128, SLH-DSA-SHAKE-128S-WITH-SHAKE128, 2.16.840.1.101.3.4.3.41",
        "HashSLH-DSA-SHAKE-128f-SHAKE128, SLH-DSA-SHAKE-128F-WITH-SHAKE128, 2.16.840.1.101.3.4.3.42",
        "HashSLH-DSA-SHAKE-192s-SHAKE256, SLH-DSA-SHAKE-192S-WITH-SHAKE256, 2.16.840.1.101.3.4.3.43",
        "HashSLH-DSA-SHAKE-192f-SHAKE256, SLH-DSA-SHAKE-192F-WITH-SHAKE256, 2.16.840.1.101.3.4.3.44",
        "HashSLH-DSA-SHAKE-256s-SHAKE256, SLH-DSA-SHAKE-256S-WITH-SHAKE256, 2.16.840.1.101.3.4.3.45",
        "HashSLH-DSA-SHAKE-256f-SHAKE256, SLH-DSA-SHAKE-256F-WITH-SHAKE256, 2.16.840.1.101.3.4.3.46"
    })
    void resolvesPostQuantumSignaturesAsTheSignatureMapperDoes(
            String expected, String name, String oid) {
        final DetectionLocation location =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        final List<String> aliases =
                name.equals(oid) ? List.of(name) : List.of(name, oid, "OID." + oid, "oid." + oid);
        for (String alias : aliases) {
            final INode algorithm = new JcaAlgorithmMapper().parse(alias, location).orElseThrow();
            assertThat(algorithm.is(Signature.class)).as(alias).isTrue();
            assertThat(algorithm.asString()).as(alias).isEqualTo(expected);
            assertThat(algorithm instanceof SPHINCSPlus || algorithm instanceof MLDSA)
                    .as(alias)
                    .isTrue();
            assertThat(algorithm instanceof HashSLHDSA || algorithm instanceof HashMLDSA)
                    .as(alias)
                    .isEqualTo(expected.startsWith("Hash"));
            assertSameNode(
                    algorithm, new JcaSignatureMapper().parse(alias, location).orElseThrow());
        }
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "OID.1.3.14.7.2.1.99",
                "2.16.840.1.101.3.4.3.16",
                "2.16.840.1.101.3.4.3.47",
                "2.16.840.1.101.3.4.3.99",
                "OID.2.16.840.1.101.3.4.3.99",
                "2.16.840.1.101.3.4.4.9",
                "SLH-DSA-SHA2-128S-WITH-SHA512",
                "ML-DSA-44-WITH-SHA256",
                "SHA256withSLH-DSA",
                "SHA512withML-DSA"
            })
    void leavesUnassignedIdentifiersUnknown(String name) {
        final DetectionLocation location =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        final INode algorithm = new JcaAlgorithmMapper().parse(name, location).orElseThrow();
        assertThat(algorithm.is(Unknown.class)).isTrue();
        assertThat(algorithm).isNotInstanceOf(SPHINCSPlus.class).isNotInstanceOf(MLDSA.class);
        assertThat(algorithm.asString()).isEqualTo(name);
        assertThat(algorithm.getChildren().keySet()).containsExactly(Unknown.class);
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
