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
package com.ibm.engine.model.factory;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.ResolvedValue;
import com.ibm.engine.model.AlgorithmParameter;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class AlgorithmParameterFactoryTest {

    @ParameterizedTest
    @ValueSource(longs = {0x80000000L, 0xffffffffL, Long.MIN_VALUE, Long.MAX_VALUE})
    void preservesLargeIntegersAndTheirLocation(long value) {
        final var factory = new AlgorithmParameterFactory<String>(AlgorithmParameter.Kind.N);
        assertThat(factory.apply(new ResolvedValue<>(value, "argument")))
                .contains(
                        new AlgorithmParameter<>(
                                Long.toString(value), AlgorithmParameter.Kind.N, "argument"));
    }

    @ParameterizedTest
    @MethodSource("unsupportedValues")
    void rejectsNonIntegralAndNonTextValues(Object value) {
        final var factory = new AlgorithmParameterFactory<String>(AlgorithmParameter.Kind.ANY);
        assertThat(factory.apply(new ResolvedValue<>(value, "argument"))).isEmpty();
    }

    private static Stream<Object> unsupportedValues() {
        return Stream.of(1.5, Double.NaN, Double.POSITIVE_INFINITY, true);
    }
}
