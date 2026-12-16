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
package com.ibm.engine.language.csharp;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.language.csharp.tree.CSharpTree;
import com.ibm.engine.rule.Parameter;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Covers {@link CSharpTypeInference#isDefinitelyIncompatible}, which decides whether the argument
 * binder may rule out an argument for a declared parameter type.
 *
 * <p>Only the current rule supplies named types. A name that is distinctive in one signature can be
 * an unknown implementation of an interface in another.
 */
class CSharpTypeInferenceTest {

    @Test
    void aTypeDeclaredForAnotherParameterIsReservedForIt() {
        assertThat(incompatible("RSASignaturePadding", "HashAlgorithmName", "RSASignaturePadding"))
                .isTrue();
        assertThat(incompatible("HashAlgorithmName", "RSASignaturePadding", "HashAlgorithmName"))
                .isTrue();
        assertThat(incompatible("Format", "Options", "Format")).isTrue();
        assertThat(incompatible("Format", "Options")).isFalse();
    }

    @Test
    void theSameTypeIsCompatible() {
        assertThat(incompatible("HashAlgorithmName", "HashAlgorithmName")).isFalse();
        assertThat(incompatible("byte[]", "Span<byte>")).isFalse();
    }

    @Test
    void classTypesInAHierarchyAreNotRuledOut() {
        // RSA is an AsymmetricAlgorithm, so these must stay possible
        assertThat(incompatible("RSA", "AsymmetricAlgorithm")).isFalse();
        assertThat(incompatible("AsymmetricAlgorithm", "RSA")).isFalse();
        assertThat(incompatible("ECDsa", "AsymmetricAlgorithm")).isFalse();
    }

    @Test
    void anUnknownTypeIsNeverRuledOut() {
        assertThat(incompatible("Foo", "HashAlgorithmName")).isFalse();
        assertThat(incompatible("HashAlgorithmName", "Foo")).isFalse();
    }

    @Test
    void aPrimitiveIsStillRuledOutForAKnownType() {
        assertThat(incompatible("int", "HashAlgorithmName")).isTrue();
        assertThat(incompatible("string", "RSASignaturePadding")).isTrue();
        assertThat(incompatible("bool", "Options")).isTrue();
    }

    private static boolean incompatible(String actual, String expected, String... otherTypes) {
        List<Parameter<CSharpTree>> parameters = new ArrayList<>();
        parameters.add(new Parameter<>(expected, 0, false, List.of()));
        for (String type : otherTypes) {
            parameters.add(new Parameter<>(type, parameters.size(), false, List.of()));
        }
        return CSharpTypeInference.isDefinitelyIncompatible(actual, expected, parameters);
    }
}
