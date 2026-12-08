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

import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.curves.Secp256r1;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class JcaCurveMapperTest {

    private final JcaCurveMapper mapper = new JcaCurveMapper();
    private final DetectionLocation location =
            new DetectionLocation("testfile", 1, 1, List.of(), () -> "Jca");

    @ParameterizedTest
    @ValueSource(
            strings = {
                "secp256r1",
                "NIST P-256",
                "X9.62 prime256v1",
                "1.2.840.10045.3.1.7",
                "prime256v1",
                "P-256"
            })
    void mapsJavaNamesToTheSameCurve(String name) {
        assertThat(
                        mapper.parse(name, location)
                                .flatMap(curve -> curve.hasChildOfType(EllipticCurve.class)))
                .hasValue(new Secp256r1(location))
                .hasValueSatisfying(curve -> assertThat(curve).isInstanceOf(Secp256r1.class));
    }

    @ParameterizedTest
    @ValueSource(strings = {"P256", "nistP256", "OID.1.2.840.10045.3.1.7"})
    void ignoresNamesUnsupportedByTheJavaProviders(String name) {
        assertThat(mapper.parse(name, location)).isEmpty();
    }
}
