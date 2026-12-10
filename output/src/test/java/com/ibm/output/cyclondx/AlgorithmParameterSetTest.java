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
package com.ibm.output.cyclondx;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.cyclonedx.model.Component;
import org.junit.jupiter.api.Test;

class AlgorithmParameterSetTest {

    @Test
    void exportsKeyLengthOnlyWhenKnown() {
        // Both findings have a 128-bit block size, and only one has a known key length.
        final DetectionLocation location =
                new DetectionLocation("testfile", 1, 1, List.of("test"), () -> "Jca");
        final AES unknown = new AES(new CBC(location), location);
        final AES known = new AES(192, new CBC(location), location);
        final CBOMOutputFile output =
                new CBOMOutputFileFactory().createOutputFormat(List.of(unknown, known));

        // The block size leaves the unsized finding's parameter set unset.
        assertThat(output.getBom().getComponents())
                .extracting(
                        Component::getName,
                        component ->
                                component
                                        .getCryptoProperties()
                                        .getAlgorithmProperties()
                                        .getParameterSetIdentifier())
                .containsExactlyInAnyOrder(tuple("AES-CBC", null), tuple("AES-192-CBC", "192"));
    }
}
