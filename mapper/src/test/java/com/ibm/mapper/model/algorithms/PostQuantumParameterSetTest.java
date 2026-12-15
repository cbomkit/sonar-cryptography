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
package com.ibm.mapper.model.algorithms;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Pins the FIPS 204 and FIPS 205 tables, and the nodes built from them. */
class PostQuantumParameterSetTest {

    private static final DetectionLocation LOCATION =
            new DetectionLocation("testfile", 1, 1, List.of("test"), "test");

    @ParameterizedTest
    @CsvSource({
        "SHA2-128s, 2.16.840.1.101.3.4.3.20, 2.16.840.1.101.3.4.3.35, SHA-256",
        "SHA2-128f, 2.16.840.1.101.3.4.3.21, 2.16.840.1.101.3.4.3.36, SHA-256",
        "SHA2-192s, 2.16.840.1.101.3.4.3.22, 2.16.840.1.101.3.4.3.37, SHA-512",
        "SHA2-192f, 2.16.840.1.101.3.4.3.23, 2.16.840.1.101.3.4.3.38, SHA-512",
        "SHA2-256s, 2.16.840.1.101.3.4.3.24, 2.16.840.1.101.3.4.3.39, SHA-512",
        "SHA2-256f, 2.16.840.1.101.3.4.3.25, 2.16.840.1.101.3.4.3.40, SHA-512",
        "SHAKE-128s, 2.16.840.1.101.3.4.3.26, 2.16.840.1.101.3.4.3.41, SHAKE128",
        "SHAKE-128f, 2.16.840.1.101.3.4.3.27, 2.16.840.1.101.3.4.3.42, SHAKE128",
        "SHAKE-192s, 2.16.840.1.101.3.4.3.28, 2.16.840.1.101.3.4.3.43, SHAKE256",
        "SHAKE-192f, 2.16.840.1.101.3.4.3.29, 2.16.840.1.101.3.4.3.44, SHAKE256",
        "SHAKE-256s, 2.16.840.1.101.3.4.3.30, 2.16.840.1.101.3.4.3.45, SHAKE256",
        "SHAKE-256f, 2.16.840.1.101.3.4.3.31, 2.16.840.1.101.3.4.3.46, SHAKE256"
    })
    void slhDsaParameterSetsMatchFips205(
            String identifier, String oid, String hashOid, String preHash) {
        final SPHINCSPlus.ParameterSet parameterSet =
                SPHINCSPlus.ParameterSet.of(identifier).orElseThrow();
        assertThat(parameterSet.identifier()).isEqualTo(identifier);
        assertThat(parameterSet.oid()).isEqualTo(oid);
        assertThat(parameterSet.hashOid()).isEqualTo(hashOid);

        final MessageDigest digest = parameterSet.preHash(LOCATION, NodeOrigin.ENRICHED);
        assertThat(digest.asString()).isEqualTo(preHash);
        assertThat(digest.getOrigin()).isEqualTo(NodeOrigin.ENRICHED);
        final Class<? extends INode> digestKind =
                preHash.startsWith("SHAKE") ? ExtendableOutputFunction.class : MessageDigest.class;
        assertThat(digest.getKind()).isEqualTo(digestKind);

        final SPHINCSPlus pure = new SPHINCSPlus(parameterSet, LOCATION);
        assertThat(pure).isExactlyInstanceOf(SPHINCSPlus.class);
        assertThat(pure.asString()).isEqualTo("SLH-DSA-" + identifier);
        assertThat(pure.getChildren().keySet()).containsExactly(ParameterSetIdentifier.class);

        final HashSLHDSA hash =
                new HashSLHDSA(parameterSet, parameterSet.preHash(LOCATION, NodeOrigin.DETECTED));
        assertThat(hash.asString()).isEqualTo("HashSLH-DSA-" + identifier + "-" + preHash);
        assertThat(hash.getChildren().keySet())
                .containsExactlyInAnyOrder(ParameterSetIdentifier.class, digestKind);
        assertThat(hash.getPreHash().map(INode::getOrigin)).contains(NodeOrigin.DETECTED);
        assertThat(hash.getDetectionContext()).isEqualTo(LOCATION);
    }

    @ParameterizedTest
    @CsvSource({
        "44, 2.16.840.1.101.3.4.3.17, 2.16.840.1.101.3.4.3.32",
        "65, 2.16.840.1.101.3.4.3.18, 2.16.840.1.101.3.4.3.33",
        "87, 2.16.840.1.101.3.4.3.19, 2.16.840.1.101.3.4.3.34"
    })
    void mlDsaParameterSetsMatchFips204(String identifier, String oid, String hashOid) {
        final MLDSA.ParameterSet parameterSet = MLDSA.ParameterSet.of(identifier).orElseThrow();
        assertThat(parameterSet.identifier()).isEqualTo(Integer.parseInt(identifier));
        assertThat(parameterSet.oid()).isEqualTo(oid);
        assertThat(parameterSet.hashOid()).isEqualTo(hashOid);
    }

    @Test
    void hashMlDsaWithADigestButNoParameterSet() {
        final HashMLDSA hash = new HashMLDSA(new SHA2(512, LOCATION));
        assertThat(hash.asString()).isEqualTo("HashML-DSA-SHA-512");
        assertThat(hash.getChildren().keySet()).containsExactly(MessageDigest.class);
        assertThat(hash.getDetectionContext()).isEqualTo(LOCATION);
    }

    @ParameterizedTest
    @ValueSource(strings = {"sha2-128s", "SHA2-128S", "SHA2-512s", "SHAKE-128", ""})
    void slhDsaParameterSetsAreLookedUpByTheirExactSpelling(String identifier) {
        assertThat(SPHINCSPlus.ParameterSet.of(identifier)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"128", "044", "ML-DSA-44", ""})
    void mlDsaParameterSetsAreLookedUpByTheirNumber(String identifier) {
        assertThat(MLDSA.ParameterSet.of(identifier)).isEmpty();
    }

    @Test
    void everyOidIsDistinct() {
        final List<String> oids =
                Stream.concat(
                                Arrays.stream(SPHINCSPlus.ParameterSet.values())
                                        .flatMap(set -> Stream.of(set.oid(), set.hashOid())),
                                Arrays.stream(MLDSA.ParameterSet.values())
                                        .flatMap(set -> Stream.of(set.oid(), set.hashOid())))
                        .toList();
        assertThat(oids).hasSize(30).doesNotHaveDuplicates();
    }
}
