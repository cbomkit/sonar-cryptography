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
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.HashMLDSA;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.algorithms.SHA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SHA3;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.utils.DetectionLocation;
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

    @Test
    void NONEwithRSA() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaSignatureMapper jcaSignatureMapper = new JcaSignatureMapper();
        Optional<Signature> signatureOptional =
                jcaSignatureMapper.parse("NONEwithRSA", testDetectionLocation);

        assertThat(signatureOptional).isPresent();
        assertThat(signatureOptional.get().is(Signature.class)).isTrue();
        assertThat(signatureOptional.get().getFormat()).isEmpty();
        assertThat(signatureOptional.get().getDigest()).isEmpty();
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

    @Test
    void SHA1withDSAinP1363Format() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaSignatureMapper jcaSignatureMapper = new JcaSignatureMapper();
        Optional<Signature> signatureOptional =
                jcaSignatureMapper.parse("SHA1withDSAinP1363Format", testDetectionLocation);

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

    @Test
    void RSASSA_PSS() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaSignatureMapper jcaSignatureMapper = new JcaSignatureMapper();
        Optional<Signature> signatureOptional =
                jcaSignatureMapper.parse("RSASSA-PSS", testDetectionLocation);

        assertThat(signatureOptional).isPresent();
        assertThat(signatureOptional.get()).isInstanceOf(RSAssaPSS.class);
        assertThat(signatureOptional.get().is(ProbabilisticSignatureScheme.class)).isTrue();
        assertThat(signatureOptional.get().getName()).isEqualTo("RSA-PSS");
        assertThat(signatureOptional.get().getFormat()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"SLH-DSA", "slh-dsa"})
    void genericSlhDsaLeavesTheParameterSetOpen(String name) {
        final Signature signature = new JcaSignatureMapper().parse(name, LOCATION).orElseThrow();
        assertThat(signature).isExactlyInstanceOf(SPHINCSPlus.class);
        assertThat(signature.asString()).isEqualTo("SLH-DSA");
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
        for (String alias :
                List.of(
                        name,
                        name.toUpperCase(Locale.ROOT),
                        name.toLowerCase(Locale.ROOT),
                        oid,
                        "OID." + oid)) {
            final Signature signature =
                    new JcaSignatureMapper().parse(alias, LOCATION).orElseThrow();
            // pure SLH-DSA: the parameter set keeps its FIPS 205 spelling and names no digest
            assertThat(signature).as(alias).isExactlyInstanceOf(SPHINCSPlus.class);
            assertThat(signature.asString()).as(alias).isEqualTo(name);
            assertThat(signature.hasChildOfType(ParameterSetIdentifier.class))
                    .as(alias)
                    .map(INode::asString)
                    .contains(parameterSet);
            assertThat(signature.hasChildOfType(MessageDigest.class)).as(alias).isEmpty();
            assertThat(signature.hasChildOfType(ExtendableOutputFunction.class))
                    .as(alias)
                    .isEmpty();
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
        for (String alias :
                List.of(
                        name.toUpperCase(Locale.ROOT),
                        name.toLowerCase(Locale.ROOT),
                        oid,
                        "OID." + oid)) {
            final Signature signature =
                    new JcaSignatureMapper().parse(alias, LOCATION).orElseThrow();
            assertThat(signature).as(alias).isInstanceOf(HashSLHDSA.class);
            assertThat(signature.asString())
                    .as(alias)
                    .isEqualTo("HashSLH-DSA-" + parameterSet + "-" + digest);
            assertThat(signature.hasChildOfType(ParameterSetIdentifier.class))
                    .as(alias)
                    .map(INode::asString)
                    .contains(parameterSet);
            // the name and the OID both name the digest, so it is detected rather than enriched
            final INode preHash = ((HashSLHDSA) signature).getPreHash().orElseThrow();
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
    void resolvesMlDsaParameterSetsFromOids(String parameterSet, String oid) {
        final JcaSignatureMapper mapper = new JcaSignatureMapper();
        final Signature byName = mapper.parse("ML-DSA-" + parameterSet, LOCATION).orElseThrow();
        for (String alias : List.of(oid, "OID." + oid, "oid." + oid)) {
            final Signature signature = mapper.parse(alias, LOCATION).orElseThrow();
            assertThat(signature)
                    .as(alias)
                    .isExactlyInstanceOf(MLDSA.class)
                    .isNotInstanceOf(HashMLDSA.class);
            assertThat(signature.asString()).as(alias).isEqualTo(byName.asString());
            assertThat(signature.hasChildOfType(ParameterSetIdentifier.class))
                    .as(alias)
                    .map(INode::asString)
                    .contains(parameterSet);
            assertThat(signature.getChildren().keySet())
                    .as(alias)
                    .isEqualTo(byName.getChildren().keySet());
        }
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(
            strings = {
                "2.16.840.1.101.3.4.3.99",
                "OID.2.16.840.1.101.3.4.3.99",
                "2.16.840.1.101.3.4.3.20.1",
                "2.16.840.1.101.3.4.3",
                "SLH-DSA-SHA2-512s",
                "SLH-DSA-SHA2-128",
                // Bouncy Castle registers each HashSLH-DSA set only with its paired digest
                "SLH-DSA-SHA2-128S-WITH-SHA512",
                "SLH-DSA-SHAKE-256F-WITH-SHAKE128",
                "SLH-DSA-SHA2-128S-WITH",
                "SHA256withSLH-DSA-SHA2-128s"
            })
    void doesNotGuessAnSlhDsaOrMlDsaParameterSet(String name) {
        assertThat(new JcaSignatureMapper().parse(name, LOCATION)).isEmpty();
    }
}
