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

import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.CMAC;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.cyclonedx.model.Component;
import org.junit.jupiter.api.Test;

class AlgorithmParameterSetTest {

    @Test
    void nestedParametersAreCapturedWhenEachOccurrenceIsAdded() {
        // Both CMAC variants display as CMAC-AES. Reuse the same input tree for a second size.
        final DetectionLocation first = new DetectionLocation("first.java");
        final AES cipher = new AES(128, first);
        final CMAC mac = new CMAC(cipher);
        final CBOMOutputFile output = new CBOMOutputFileFactory().createOutputFormat(List.of(mac));
        cipher.put(new KeyLength(256, first));
        output.add(List.of(mac));

        // A different origin, use and location still describe the first variant.
        final DetectionLocation other = new DetectionLocation("other.java");
        final AES repeated = new AES(other);
        repeated.put(KeyLength.ofDefault(128, other));
        repeated.put(new Encrypt(other));
        output.add(List.of(new CMAC(repeated)));

        // Each parent keeps exactly its own cipher, even after the input was mutated.
        final var bom = output.getBom();
        assertThat(bom.getComponents())
                .extracting(Component::getName, c -> c.getEvidence().getOccurrences().size())
                .containsExactly(
                        tuple("CMAC-AES", 2), tuple("AES-128", 2),
                        tuple("CMAC-AES", 1), tuple("AES-256", 1));
        assertThat(bom.getDependencies())
                .hasSize(2)
                .allSatisfy(edge -> assertThat(edge.getDependencies()).hasSize(1));
    }

    @Test
    void changingTheOriginalPaddingDoesNotChangeTheRegisteredAlgorithm() {
        // Both variants have the same kind and name, so equality must inspect the padding.
        final DetectionLocation first = new DetectionLocation("first.java");
        final Padding padding = new Padding("PSS", first);
        final SaltLength salt = new SaltLength(256, first);
        padding.put(salt);
        final RSAssaPSS rsa = new RSAssaPSS(first);
        rsa.put(padding);
        final CBOMOutputFile output = new CBOMOutputFileFactory().createOutputFormat(List.of(rsa));
        assertThat(padding.getChildren().get(SaltLength.class)).isSameAs(salt);

        // Reuse the original node, then supply the first salt length from a different location.
        padding.put(new SaltLength(384, first));
        output.add(List.of(rsa));
        final DetectionLocation other = new DetectionLocation("other.java");
        final RSAssaPSS repeated = new RSAssaPSS(other);
        final Padding repeatedPadding = new Padding("PSS", other);
        repeatedPadding.put(new SaltLength(256, other));
        repeated.put(repeatedPadding);
        output.add(List.of(repeated));

        // Only the original component receives the third occurrence.
        assertThat(output.getBom().getComponents())
                .filteredOn(component -> component.getName().equals("RSA-PSS"))
                .extracting(component -> component.getEvidence().getOccurrences().size())
                .containsExactly(2, 1);
    }

    @Test
    void exportsKeyLengthOnlyWhenKnown() {
        // Both findings have a 128-bit block size, and only one has a known key length.
        final DetectionLocation location =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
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
