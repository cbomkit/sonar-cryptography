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
package com.ibm.mapper.mapper.nimbus;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.utils.DetectionLocation;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class NimbusSignatureMapperTest {
    private static final DetectionLocation HEADER = new DetectionLocation("Issuer.java", 12);

    @ParameterizedTest
    @CsvSource({
        "ES256, secp256r1, SHA-256",
        "ES256K, secp256k1, SHA-256",
        "ES384, secp384r1, SHA-384",
        "ES512, secp521r1, SHA-512"
    })
    void mapsTheHeaderToACurveAndDigestWithoutAnOperation(
            String algorithm, String curve, String digest) {
        var scheme = NimbusSignatureMapper.parseHeader(algorithm, HEADER).orElseThrow();
        assertThat(scheme).isInstanceOf(ECDSA.class);
        assertThat(scheme.getChildren()).containsOnlyKeys(EllipticCurve.class, MessageDigest.class);
        assertThat(scheme.hasChildOfType(EllipticCurve.class).map(INode::asString)).contains(curve);
        assertThat(scheme.hasChildOfType(MessageDigest.class).map(INode::asString))
                .contains(digest);
    }

    @ParameterizedTest
    @ValueSource(strings = {"RS256", "EdDSA", "ECDSASigner", "ES999"})
    void ignoresUnsupportedHeaderValues(String value) {
        assertThat(NimbusSignatureMapper.parseHeader(value, HEADER)).isEmpty();
    }
}
