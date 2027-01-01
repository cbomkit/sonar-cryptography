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
package com.ibm.plugin.rules.detection.jca.kem;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.plugin.TestBase;
import java.util.List;
import javax.annotation.Nonnull;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class JcaXWingTest extends TestBase {

    private final CBOMOutputFile output = new CBOMOutputFile();

    @Test
    void reportsXWingUnderEachBouncyCastleName() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/jca/kem/JcaXWingTestFile.java")
                .withChecks(this)
                .verifyIssues();

        // Every name leads to the same algorithm, and the size of a generator does not split it.
        assertThat(output.getBom().getComponents())
                .filteredOn(c -> c.getCryptoProperties().getAssetType() == AssetType.ALGORITHM)
                .singleElement()
                .satisfies(xWing -> {
                    final AlgorithmProperties properties =
                            xWing.getCryptoProperties().getAlgorithmProperties();
                    assertThat(xWing.getName()).isEqualTo("X-Wing");
                    assertThat(properties.getPrimitive()).isEqualTo(Primitive.KEM);
                    assertThat(properties.getParameterSetIdentifier()).isNull();
                    assertThat(xWing.getEvidence().getOccurrences())
                            .extracting(Occurrence::getLine)
                            .containsExactlyInAnyOrder(11, 16, 21, 26, 31);
                });
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        final INode node = nodes.getFirst();
        assertThat(node.asString()).isEqualTo("X-Wing");

        final INode kem;
        switch (findingId) {
            case 0, 1 -> {
                kem = node;
                assertThat(node.hasChildOfType(Encapsulate.class).isPresent())
                        .isEqualTo(findingId == 0);
                assertThat(node.hasChildOfType(Decapsulate.class).isPresent())
                        .isEqualTo(findingId == 1);
            }
            case 2, 3, 4 -> {
                assertThat(node.is(Key.class)).isTrue();
                kem = node.hasChildOfType(KeyEncapsulationMechanism.class).orElseThrow();
            }
            default -> throw new AssertionError("Unexpected finding: " + findingId);
        }
        assertThat(kem.is(KeyEncapsulationMechanism.class)).isTrue();
        assertThat(kem.hasChildOfType(Unknown.class)).isEmpty();
        assertThat(kem.hasChildOfType(Oid.class))
                .map(INode::asString)
                .contains("1.3.6.1.4.1.62253.25722");
        output.add(nodes);
    }
}
