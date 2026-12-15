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
package com.ibm.engine.language.python;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class PythonIntegerTest {
    @ParameterizedTest
    @CsvSource({
        "32, *, 8, 256",
        "16, +, 16, 32",
        "512, -, 256, 256",
        "2048, //, 16, 128",
        "-7, //, 2, -4",
        "-7, %, 2, 1",
        "2, **, 8, 256",
        "1, <<, 8, 256",
        "4096, >>, 4, 256",
        "384, &, 256, 256",
        "128, |, 64, 192",
        "384, ^, 128, 256",
    })
    void calculatesWithPythonSemantics(int left, String operator, int right, int expected) {
        assertThat(PythonInteger.calculate(left, operator, right)).isEqualTo(expected);
    }

    @ParameterizedTest
    @CsvSource({
        "256, /, 8",
        "1, @, 2",
        "1, <<, -1",
        "2, **, -1",
    })
    void hasNoIntegerResult(int left, String operator, int right) {
        assertThat(PythonInteger.calculate(left, operator, right)).isNull();
    }

    @ParameterizedTest
    @CsvSource({"1, //, 0", "1, %, 0", "2147483647, *, 2", "3, **, 31"})
    void rejectsUndefinedAndOversizedResults(int left, String operator, int right) {
        assertThatThrownBy(() -> PythonInteger.calculate(left, operator, right))
                .isInstanceOf(ArithmeticException.class);
    }
}
