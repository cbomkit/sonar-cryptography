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

import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.HashMLDSA;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.algorithms.SHA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SHA3;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class JcaSignatureMapperTest {

    private static final DetectionLocation LOCATION =
            new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

    @ParameterizedTest
    @ValueSource(strings = {"NONEwithRSA", "withRSA", "RSA"})
    void mapsRsaWithoutADigest(String name) {
        final Signature signature = new JcaSignatureMapper().parse(name, LOCATION).orElseThrow();
        assertThat(signature).isInstanceOf(RSA.class);
        assertThat(signature.is(Signature.class)).isTrue();
        assertThat(signature.getFormat()).isEmpty();
        assertThat(signature.getDigest()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"SHA256withRSA", "  SHA256withRSA "})
    void ignoresSurroundingWhitespaceWhenSplittingTheSignature(String name) {
        assertThat(new JcaSignatureMapper().parse(name, LOCATION))
                .map(INode::asString)
                .contains("RSA-PKCS1-1.5-SHA-256");
    }

    @ParameterizedTest
    @ValueSource(strings = {"SinglewithRSAformat", "FormatwithRSAinX", "İİİİİwith", "SHA256with"})
    void ignoresMalformedOrMissingSignatureSchemes(String name) {
        assertThat(new JcaSignatureMapper().parse(name, LOCATION)).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({
        "RIPEMD160withRSA, RIPEMD-160",
        "SHA512(256)withRSA, SHA-512/256",
        "SHAKE256withECDSA, SHAKE256"
    })
    void mapsTheDigestOfBouncyCastleSignatures(String name, String digest) {
        final Signature signature = new JcaSignatureMapper().parse(name, LOCATION).orElseThrow();
        assertThat(signature.getChildren().values()).extracting(INode::asString).contains(digest);
    }

    @Test
    void SHA384withDSA() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaSignatureMapper jcaSignatureMapper = new JcaSignatureMapper();
        Optional<Signature> signatureOptional =
                jcaSignatureMapper.parse("SHA384withDSA", testDetectionLocation);

        assertThat(signatureOptional).isPresent();
        assertThat(signatureOptional.get()).isInstanceOf(DSA.class);
        assertThat(signatureOptional.get().getFormat()).isEmpty();

        assertThat(signatureOptional.get().getDigest()).isPresent();
        MessageDigest messageDigest = signatureOptional.get().getDigest().get();
        assertThat(messageDigest).isInstanceOf(SHA2.class);
        assertThat(messageDigest.getName()).isEqualTo("SHA-384");
        assertThat(messageDigest.getDigestSize()).isPresent();
        assertThat(messageDigest.getDigestSize().get().getValue()).isEqualTo(384);
    }

    @Test
    void SHA3_224withECDSA() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaSignatureMapper jcaSignatureMapper = new JcaSignatureMapper();
        Optional<Signature> signatureOptional =
                jcaSignatureMapper.parse("SHA3-224withECDSA", testDetectionLocation);

        assertThat(signatureOptional).isPresent();
        assertThat(signatureOptional.get()).isInstanceOf(ECDSA.class);
        assertThat(signatureOptional.get().getFormat()).isEmpty();

        assertThat(signatureOptional.get().getDigest()).isPresent();
        MessageDigest messageDigest = signatureOptional.get().getDigest().get();
        assertThat(messageDigest).isInstanceOf(SHA3.class);
        assertThat(messageDigest.getName()).isEqualTo("SHA3-224");
        assertThat(messageDigest.getDigestSize()).isPresent();
        assertThat(messageDigest.getDigestSize().get().getValue()).isEqualTo(224);
    }

    @ParameterizedTest
    @ValueSource(strings = {"SHA1withDSAinP1363Format", "  SHA1WITHDSAINP1363Format "})
    void preservesTheOutputFormatWhenSplittingTheSignature(String name) {
        Optional<Signature> signatureOptional = new JcaSignatureMapper().parse(name, LOCATION);

        assertThat(signatureOptional).isPresent();
        assertThat(signatureOptional.get()).isInstanceOf(DSA.class);
        assertThat(signatureOptional.get().getFormat()).isPresent();
        assertThat(signatureOptional.get().getFormat().get().getValue()).isEqualTo("P1363Format");

        assertThat(signatureOptional.get().getDigest()).isPresent();
        MessageDigest messageDigest = signatureOptional.get().getDigest().get();
        assertThat(messageDigest).isInstanceOf(SHA.class);
        assertThat(messageDigest.getName()).isEqualTo("SHA-1");
        assertThat(messageDigest.getDigestSize()).isPresent();
        assertThat(messageDigest.getDigestSize().get().getValue()).isEqualTo(160);
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "RSASSA-PSS",
                "RSAPSS",
                "1.2.840.113549.1.1.10",
                "OID.1.2.840.113549.1.1.10"
            })
    void mapsRsaPssForBothKeysAndSignatures(String name) {
        final Signature signature = new JcaSignatureMapper().parse(name, LOCATION).orElseThrow();
        final INode key = new JcaAlgorithmMapper().parse(name, LOCATION).orElseThrow();
        for (INode algorithm : List.of(signature, key)) {
            assertThat(algorithm).isInstanceOf(RSAssaPSS.class);
            assertThat(algorithm.getKind()).isEqualTo(ProbabilisticSignatureScheme.class);
            assertThat(algorithm.asString()).isEqualTo("RSA-PSS");
            assertThat(algorithm.hasChildOfType(Oid.class))
                    .map(INode::asString)
                    .contains("1.2.840.113549.1.1.10");
        }
        assertThat(signature.getFormat()).isEmpty();
        assertThat(signature.getDigest()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"SLH-DSA", "slh-dsa", "SLHDSA", " SLH-DSA "})
    void genericSlhDsaLeavesTheParameterSetOpen(String name) {
        final Signature signature = new JcaSignatureMapper().parse(name, LOCATION).orElseThrow();
        assertThat(signature).isExactlyInstanceOf(SPHINCSPlus.class);
        assertThat(signature.asString()).isEqualTo("SLH-DSA");
        assertThat(signature.getChildren()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"HASH-SLH-DSA", "hash-slh-dsa", "HASHWITHSLHDSA", "HashWithSlhDsa"})
    void genericHashSlhDsaLeavesTheParameterSetAndDigestOpen(String name) {
        final Signature signature = new JcaSignatureMapper().parse(name, LOCATION).orElseThrow();
        assertThat(signature).isExactlyInstanceOf(HashSLHDSA.class);
        assertThat(signature.asString()).isEqualTo("HashSLH-DSA");
        // the key decides the parameter set and so the digest, which is not guessed
        assertThat(signature.getChildren()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"ML-DSA", "ml-dsa", "MLDSA"})
    void genericMlDsaLeavesTheParameterSetOpen(String name) {
        final Signature signature = new JcaSignatureMapper().parse(name, LOCATION).orElseThrow();
        assertThat(signature).isExactlyInstanceOf(MLDSA.class);
        assertThat(signature.asString()).isEqualTo("ML-DSA");
        assertThat(signature.getChildren()).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({
        "SHA2-128s, 2.16.840.1.101.3.4.3.20",
        "SHA2-128f, 2.16.840.1.101.3.4.3.21",
        "SHA2-192s, 2.16.840.1.101.3.4.3.22",
        "SHA2-192f, 2.16.840.1.101.3.4.3.23",
        "SHA2-256s, 2.16.840.1.101.3.4.3.24",
        "SHA2-256f, 2.16.840.1.101.3.4.3.25",
        "SHAKE-128s, 2.16.840.1.101.3.4.3.26",
        "SHAKE-128f, 2.16.840.1.101.3.4.3.27",
        "SHAKE-192s, 2.16.840.1.101.3.4.3.28",
        "SHAKE-192f, 2.16.840.1.101.3.4.3.29",
        "SHAKE-256s, 2.16.840.1.101.3.4.3.30",
        "SHAKE-256f, 2.16.840.1.101.3.4.3.31"
    })
    void resolvesSlhDsaParameterSetsFromNamesAndOids(String parameterSet, String oid) {
        final String name = "SLH-DSA-" + parameterSet;
        for (String alias : aliases(name, oid)) {
            final Signature signature =
                    new JcaSignatureMapper().parse(alias, LOCATION).orElseThrow();
            // pure SLH-DSA: the parameter set keeps its FIPS 205 spelling and names no digest
            assertThat(signature).as(alias).isExactlyInstanceOf(SPHINCSPlus.class);
            assertThat(signature.asString()).as(alias).isEqualTo(name);
            assertThat(signature.hasChildOfType(ParameterSetIdentifier.class))
                    .as(alias)
                    .map(INode::asString)
                    .contains(parameterSet);
            assertThat(signature.getChildren().keySet())
                    .as(alias)
                    .containsExactly(ParameterSetIdentifier.class);
        }
    }

    @ParameterizedTest
    @CsvSource({
        "SHA2-128s, SHA256, SHA-256, 2.16.840.1.101.3.4.3.35",
        "SHA2-128f, SHA256, SHA-256, 2.16.840.1.101.3.4.3.36",
        "SHA2-192s, SHA512, SHA-512, 2.16.840.1.101.3.4.3.37",
        "SHA2-192f, SHA512, SHA-512, 2.16.840.1.101.3.4.3.38",
        "SHA2-256s, SHA512, SHA-512, 2.16.840.1.101.3.4.3.39",
        "SHA2-256f, SHA512, SHA-512, 2.16.840.1.101.3.4.3.40",
        "SHAKE-128s, SHAKE128, SHAKE128, 2.16.840.1.101.3.4.3.41",
        "SHAKE-128f, SHAKE128, SHAKE128, 2.16.840.1.101.3.4.3.42",
        "SHAKE-192s, SHAKE256, SHAKE256, 2.16.840.1.101.3.4.3.43",
        "SHAKE-192f, SHAKE256, SHAKE256, 2.16.840.1.101.3.4.3.44",
        "SHAKE-256s, SHAKE256, SHAKE256, 2.16.840.1.101.3.4.3.45",
        "SHAKE-256f, SHAKE256, SHAKE256, 2.16.840.1.101.3.4.3.46"
    })
    void resolvesHashSlhDsaParameterSetsFromNamesAndOids(
            String parameterSet, String digestName, String digest, String oid) {
        final String name = "SLH-DSA-" + parameterSet + "-WITH-" + digestName;
        final Class<? extends INode> digestKind =
                digest.startsWith("SHAKE") ? ExtendableOutputFunction.class : MessageDigest.class;
        for (String alias : aliases(name, oid)) {
            final Signature signature =
                    new JcaSignatureMapper().parse(alias, LOCATION).orElseThrow();
            assertThat(signature).as(alias).isExactlyInstanceOf(HashSLHDSA.class);
            assertThat(signature.asString())
                    .as(alias)
                    .isEqualTo("HashSLH-DSA-" + parameterSet + "-" + digest);
            assertThat(signature.hasChildOfType(ParameterSetIdentifier.class))
                    .as(alias)
                    .map(INode::asString)
                    .contains(parameterSet);
            assertThat(signature.getChildren().keySet())
                    .as(alias)
                    .containsExactlyInAnyOrder(ParameterSetIdentifier.class, digestKind);
            // the name and the OID both name the digest, so it is detected rather than enriched
            final INode preHash = signature.getChildren().get(digestKind);
            assertThat(preHash.asString()).as(alias).isEqualTo(digest);
            assertThat(preHash.getOrigin()).as(alias).isEqualTo(NodeOrigin.DETECTED);
        }
    }

    @ParameterizedTest
    @CsvSource({
        "44, 2.16.840.1.101.3.4.3.17",
        "65, 2.16.840.1.101.3.4.3.18",
        "87, 2.16.840.1.101.3.4.3.19"
    })
    void resolvesMlDsaParameterSetsFromNamesAndOids(String parameterSet, String oid) {
        for (String alias : aliases("ML-DSA-" + parameterSet, oid)) {
            final Signature signature =
                    new JcaSignatureMapper().parse(alias, LOCATION).orElseThrow();
            assertThat(signature).as(alias).isExactlyInstanceOf(MLDSA.class);
            assertThat(signature.asString()).as(alias).isEqualTo("ML-DSA-" + parameterSet);
            assertThat(signature.hasChildOfType(ParameterSetIdentifier.class))
                    .as(alias)
                    .map(INode::asString)
                    .contains(parameterSet);
            assertThat(signature.getChildren().keySet())
                    .as(alias)
                    .containsExactly(ParameterSetIdentifier.class);
        }
    }

    @ParameterizedTest
    @CsvSource({
        "44, 2.16.840.1.101.3.4.3.32",
        "65, 2.16.840.1.101.3.4.3.33",
        "87, 2.16.840.1.101.3.4.3.34"
    })
    void resolvesHashMlDsaParameterSetsFromNamesAndOids(String parameterSet, String oid) {
        final List<String> names =
                new ArrayList<>(aliases("ML-DSA-" + parameterSet + "-WITH-SHA512", oid));
        names.add("SHA512WITHMLDSA" + parameterSet);
        names.add("SHA512withMLDSA" + parameterSet);
        for (String alias : names) {
            final Signature signature =
                    new JcaSignatureMapper().parse(alias, LOCATION).orElseThrow();
            assertThat(signature).as(alias).isExactlyInstanceOf(HashMLDSA.class);
            assertThat(signature.asString())
                    .as(alias)
                    .isEqualTo("HashML-DSA-" + parameterSet + "-SHA-512");
            assertThat(signature.hasChildOfType(ParameterSetIdentifier.class))
                    .as(alias)
                    .map(INode::asString)
                    .contains(parameterSet);
            assertThat(signature.getChildren().keySet())
                    .as(alias)
                    .containsExactlyInAnyOrder(ParameterSetIdentifier.class, MessageDigest.class);
            final INode preHash = signature.getChildren().get(MessageDigest.class);
            assertThat(preHash.asString()).as(alias).isEqualTo("SHA-512");
            assertThat(preHash.getOrigin()).as(alias).isEqualTo(NodeOrigin.DETECTED);
        }
    }

    @Test
    void genericHashMlDsaNamesItsDigestOnlyWhenTheNameDoes() {
        final Signature generic =
                new JcaSignatureMapper().parse("HASH-ML-DSA", LOCATION).orElseThrow();
        assertThat(generic).isExactlyInstanceOf(HashMLDSA.class);
        assertThat(generic.asString()).isEqualTo("HashML-DSA");
        assertThat(generic.getChildren()).isEmpty();

        final Signature sha512 =
                new JcaSignatureMapper().parse("SHA512WITHMLDSA", LOCATION).orElseThrow();
        assertThat(sha512).isExactlyInstanceOf(HashMLDSA.class);
        assertThat(sha512.asString()).isEqualTo("HashML-DSA-SHA-512");
        assertThat(sha512.getChildren().keySet()).containsExactly(MessageDigest.class);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(
            strings = {
                // the arcs around and between the ML-DSA, SLH-DSA and HashSLH-DSA ranges
                "2.16.840.1.101.3.4.3.16",
                "2.16.840.1.101.3.4.3.47",
                "2.16.840.1.101.3.4.3.99",
                "OID.2.16.840.1.101.3.4.3.99",
                "2.16.840.1.101.3.4.3.20.1",
                "2.16.840.1.101.3.4.3",
                "SLH-DSA-SHA2-512s",
                "SLH-DSA-SHA2-128",
                "ML-DSA-128",
                // Bouncy Castle registers each HashSLH-DSA set only with its paired digest, and
                // HashML-DSA only with SHA-512
                "SLH-DSA-SHA2-128S-WITH-SHA512",
                "SLH-DSA-SHAKE-256F-WITH-SHAKE128",
                "SLH-DSA-SHA2-128S-WITH",
                // the digest is spelled as Bouncy Castle registers it, without a hyphen
                "SLH-DSA-SHA2-128S-WITH-SHA-256",
                "SLH-DSA-SHA2-128S-WITH-SHA256-WITH-SHA256",
                "SLH-DSA-SHA2-512S-WITH-SHA512",
                "ML-DSA-44-WITH-SHA256",
                // no provider registers a digest "with" ML-DSA or SLH-DSA
                "SHA256withSLH-DSA",
                "SHA1withSLH-DSA",
                "SHA256withSLH-DSA-SHA2-128s",
                "SHA512withML-DSA",
                "SHA512withML-DSA-44"
            })
    void doesNotGuessAPostQuantumSignature(String name) {
        assertThat(new JcaSignatureMapper().parse(name, LOCATION)).isEmpty();
    }

    @Test
    void splitsADigestFromASignatureWhateverTheDefaultLocale() {
        final Locale defaultLocale = Locale.getDefault();
        try {
            // in Turkish, "I" lower-cases to a dotless "ı", so "WITH" would not contain "with"
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));
            final Signature signature =
                    new JcaSignatureMapper().parse("SHA256WITHRSA", LOCATION).orElseThrow();
            assertThat(signature).isInstanceOf(RSA.class);
            assertThat(signature.getDigest()).map(INode::asString).contains("SHA-256");
            assertThat(new JcaSignatureMapper().parse("SLH-DSA-SHAKE-128S", LOCATION))
                    .map(INode::asString)
                    .contains("SLH-DSA-SHAKE-128s");
        } finally {
            Locale.setDefault(defaultLocale);
        }
    }

    /**
     * Returns a name in its own spelling, in upper and lower case, padded with white space, and the
     * OID with the {@code OID.} prefix in either case and without it.
     */
    private static List<String> aliases(String name, String oid) {
        return List.of(
                name,
                name.toUpperCase(Locale.ROOT),
                name.toLowerCase(Locale.ROOT),
                " " + name + " ",
                oid,
                "OID." + oid,
                "oid." + oid);
    }
}
