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
package com.ibm.mapper.mapper.csharp;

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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class CSharpCurveMapperTest {

    private final CSharpCurveMapper mapper = new CSharpCurveMapper();
    private final DetectionLocation location =
            new DetectionLocation("curves.cs", 1, 1, List.of(), () -> "DotNet");

    @ParameterizedTest
    @MethodSource("modeledCurves")
    void mapsCurveNamesAndOidsToTheirModel(String name, Class<? extends EllipticCurve> model) {
        assertThat(mapper.parse(name, location))
                .hasValueSatisfying(curve -> assertThat(curve).isExactlyInstanceOf(model));
    }

    private static Stream<Arguments> modeledCurves() {
        return Stream.of(
                arguments("prime192v1", Secp192r1.class),
                arguments("nistP224", Secp224r1.class),
                arguments("prime256v1", Secp256r1.class),
                arguments("secp256k1", Secp256k1.class),
                arguments("nistP384", Secp384r1.class),
                arguments("ECDH_P384", Secp384r1.class),
                arguments("nistP521", Secp521r1.class),
                arguments("ECDSA_P521", Secp521r1.class),
                arguments("1.3.132.0.35", Secp521r1.class),
                arguments("brainpoolP256r1", Brainpoolp256r1.class),
                arguments("brainpoolP384r1", Brainpoolp384r1.class),
                arguments("1.3.36.3.3.2.8.1.1.13", Brainpoolp512r1.class),
                arguments("sect163k1", Sect163k1.class),
                arguments("sect163r2", Sect163r2.class),
                arguments("sect233k1", Sect233k1.class),
                arguments("sect233r1", Sect233r1.class),
                arguments("sect283k1", Sect283k1.class),
                arguments("sect283r1", Sect283r1.class),
                arguments("sect409k1", Sect409k1.class),
                arguments("sect409r1", Sect409r1.class),
                arguments("sect571k1", Sect571k1.class),
                arguments("1.3.132.0.39", Sect571r1.class));
    }

    @Test
    void keepsTheNameOfACurveWithoutADedicatedModel() {
        assertThat(mapper.parse("brainpoolP256t1", location))
                .hasValueSatisfying(curve -> {
                    assertThat(curve).isExactlyInstanceOf(EllipticCurve.class);
                    assertThat(curve.getValue()).isEqualTo("brainpoolP256t1");
                });
    }
}
