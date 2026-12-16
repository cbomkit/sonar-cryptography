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
import static org.junit.jupiter.params.provider.Arguments.arguments;

import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.curves.Brainpoolp256r1;
import com.ibm.mapper.model.curves.Brainpoolp384r1;
import com.ibm.mapper.model.curves.Brainpoolp512r1;
import com.ibm.mapper.model.curves.Secp192r1;
import com.ibm.mapper.model.curves.Secp224r1;
import com.ibm.mapper.model.curves.Secp256k1;
import com.ibm.mapper.model.curves.Secp256r1;
import com.ibm.mapper.model.curves.Secp384r1;
import com.ibm.mapper.model.curves.Secp521r1;
import com.ibm.mapper.model.curves.Sect163k1;
import com.ibm.mapper.model.curves.Sect163r2;
import com.ibm.mapper.model.curves.Sect233k1;
import com.ibm.mapper.model.curves.Sect233r1;
import com.ibm.mapper.model.curves.Sect283k1;
import com.ibm.mapper.model.curves.Sect283r1;
import com.ibm.mapper.model.curves.Sect409k1;
import com.ibm.mapper.model.curves.Sect409r1;
import com.ibm.mapper.model.curves.Sect571k1;
import com.ibm.mapper.model.curves.Sect571r1;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class JcaCurveMapperTest {

    private final JcaCurveMapper mapper = new JcaCurveMapper();
    private final DetectionLocation location =
            new DetectionLocation("testfile", 1, 1, List.of(), "jdk");

    @ParameterizedTest
    @MethodSource("modeledCurves")
    void mapsNamesAliasesAndOidsToTheSameCurve(
            Class<? extends EllipticCurve> model, List<String> identifiers) {
        for (String identifier : identifiers) {
            var curve =
                    mapper.parse(identifier, location)
                            .flatMap(algorithm -> algorithm.hasChildOfType(EllipticCurve.class));
            assertThat(curve)
                    .as("curve for %s", identifier)
                    .get()
                    .isInstanceOfSatisfying(
                            model,
                            node -> assertThat(node.getDetectionContext()).isEqualTo(location));
        }
    }

    private static Stream<Arguments> modeledCurves() {
        return Stream.of(
                arguments(
                        Secp192r1.class,
                        List.of(
                                "secp192r1",
                                "1.2.840.10045.3.1.1",
                                "prime192v1",
                                "X9.62 prime192v1")),
                arguments(Secp224r1.class, List.of("secp224r1", "1.3.132.0.33")),
                arguments(Secp256k1.class, List.of("secp256k1", "1.3.132.0.10", " SecP256K1 ")),
                arguments(
                        Secp256r1.class,
                        List.of(
                                "secp256r1",
                                "1.2.840.10045.3.1.7",
                                "prime256v1",
                                "X9.62 prime256v1",
                                "NIST P-256",
                                "P-256")),
                arguments(Secp384r1.class, List.of("secp384r1", "1.3.132.0.34")),
                arguments(Secp521r1.class, List.of("secp521r1", "1.3.132.0.35")),
                arguments(
                        Brainpoolp256r1.class, List.of("brainpoolP256r1", "1.3.36.3.3.2.8.1.1.7")),
                arguments(
                        Brainpoolp384r1.class, List.of("brainpoolP384r1", "1.3.36.3.3.2.8.1.1.11")),
                arguments(
                        Brainpoolp512r1.class, List.of("brainpoolP512r1", "1.3.36.3.3.2.8.1.1.13")),
                arguments(Sect163k1.class, List.of("sect163k1", "1.3.132.0.1")),
                arguments(Sect163r2.class, List.of("sect163r2", "1.3.132.0.15")),
                arguments(Sect233k1.class, List.of("sect233k1", "1.3.132.0.26")),
                arguments(Sect233r1.class, List.of("sect233r1", "1.3.132.0.27")),
                arguments(Sect283k1.class, List.of("sect283k1", "1.3.132.0.16")),
                arguments(Sect283r1.class, List.of("sect283r1", "1.3.132.0.17")),
                arguments(Sect409k1.class, List.of("sect409k1", "1.3.132.0.36")),
                arguments(Sect409r1.class, List.of("sect409r1", "1.3.132.0.37")),
                arguments(Sect571k1.class, List.of("sect571k1", "1.3.132.0.38")),
                arguments(Sect571r1.class, List.of("sect571r1", "1.3.132.0.39")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"sm2p256v1", "P256", "nistP256", "OID.1.2.840.10045.3.1.7"})
    void ignoresUnknownOrUnsupportedNames(String name) {
        assertThat(mapper.parse(name, location)).isEmpty();
    }
}
