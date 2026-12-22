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
import com.ibm.engine.model.KeySize;
import com.ibm.engine.model.Size.UnitType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class SizeFactoryTest {
    @Test
    void convertsOnlyByteLengthsThatFitInBits() {
        var factory = new KeySizeFactory<String>(UnitType.BYTE);
        assertThat(factory.apply(new ResolvedValue<>(268_435_455, "argument")))
                .contains(new KeySize<>(2_147_483_640, UnitType.BIT, "argument"));
        assertThat(factory.apply(new ResolvedValue<>(268_435_456, "argument"))).isEmpty();
        // Unchecked multiplication would report a plausible 256-bit key.
        assertThat(factory.apply(new ResolvedValue<>(536_870_944, "argument"))).isEmpty();
    }

    @ParameterizedTest
    @EnumSource(
            value = UnitType.class,
            names = {"BIT", "BYTE"})
    void measuresNumericLookingStringsAsContent(UnitType unit) {
        var factory = new KeySizeFactory<String>(unit);
        assertThat(factory.apply(new ResolvedValue<>("256", "argument")))
                .contains(new KeySize<>(24, UnitType.BIT, "argument"));
    }

    @Test
    void measuresPrimeDigitsAsBitLength() {
        var factory = new KeySizeFactory<String>(UnitType.PRIME_P);
        assertThat(factory.apply(new ResolvedValue<>("23", "argument")))
                .contains(new KeySize<>(5, UnitType.BIT, "argument"));
    }

    @Test
    void ignoresPrimeThatIsNotDigits() {
        var factory = new KeySizeFactory<String>(UnitType.PRIME_P);
        // BigInteger.TWO resolves to the field name, not to its value.
        assertThat(factory.apply(new ResolvedValue<>("TWO", "argument"))).isEmpty();
        assertThat(factory.apply(new ResolvedValue<>("", "argument"))).isEmpty();
    }

    @ParameterizedTest
    @EnumSource(
            value = UnitType.class,
            names = {"BIT", "BYTE"})
    void rejectsNegativeLengths(UnitType unit) {
        var factory = new KeySizeFactory<String>(unit);

        // The minimum integer would wrap to zero if converted from bytes first.
        assertThat(factory.apply(new ResolvedValue<>(-1, "argument"))).isEmpty();
        assertThat(factory.apply(new ResolvedValue<>(Integer.MIN_VALUE, "argument"))).isEmpty();
    }

    @ParameterizedTest
    @EnumSource(
            value = UnitType.class,
            names = {"BIT", "BYTE"})
    void acceptsZeroLength(UnitType unit) {
        var factory = new KeySizeFactory<String>(unit);
        assertThat(factory.apply(new ResolvedValue<>(0, "argument")))
                .contains(new KeySize<>(0, UnitType.BIT, "argument"));
    }
}
