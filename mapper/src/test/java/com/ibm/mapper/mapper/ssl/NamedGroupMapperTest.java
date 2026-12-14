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
package com.ibm.mapper.mapper.ssl;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class NamedGroupMapperTest {
    private final NamedGroupMapper mapper = new NamedGroupMapper();
    private final DetectionLocation location = new DetectionLocation("Test.java", 1);

    @ParameterizedTest
    @CsvSource({
        "x25519mlkem768, Curve25519, ML-KEM-768",
        "SecP256r1MLKEM768, secp256r1, ML-KEM-768",
        "SecP384r1MLKEM1024, secp384r1, ML-KEM-1024",
        "X448, Curve448,",
        "secp521r1, secp521r1,"
    })
    void pairsTheCurveWithOnlyTheSpecifiedKem(String group, String curve, String kem) {
        final TLS tls = mapper.parse(group, location).orElseThrow();
        assertThat(
                        tls.hasChildOfType(KeyAgreement.class)
                                .flatMap(agreement -> agreement.hasChildOfType(EllipticCurve.class))
                                .map(INode::asString))
                .contains(curve);
        assertThat(tls.hasChildOfType(KeyEncapsulationMechanism.class).map(INode::asString))
                .isEqualTo(Optional.ofNullable(kem));
    }

    @Test
    void standaloneKemHasNoClassicalAgreement() {
        final TLS tls = mapper.parse("MLKEM512", location).orElseThrow();
        assertThat(tls.hasChildOfType(KeyEncapsulationMechanism.class))
                .map(INode::asString)
                .contains("ML-KEM-512");
        assertThat(tls.hasChildOfType(KeyAgreement.class)).isEmpty();
    }

    @Test
    void finiteFieldGroupSpecifiesTheModulusSize() {
        final TLS tls = mapper.parse("ffdhe3072", location).orElseThrow();
        final INode agreement = tls.hasChildOfType(KeyAgreement.class).orElseThrow();
        assertThat(agreement.asString()).isEqualTo("FFDH");
        assertThat(agreement.hasChildOfType(KeyLength.class)).map(INode::asString).contains("3072");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"X25519MLKEM", "ML-KEM", "ffdhe1234", "TLSv1.3", "Ed25519"})
    void ignoresUnrecognizedGroups(String group) {
        assertThat(mapper.parse(group, location)).isEmpty();
    }
}
