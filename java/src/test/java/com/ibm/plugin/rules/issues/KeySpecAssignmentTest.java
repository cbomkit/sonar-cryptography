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
package com.ibm.plugin.rules.issues;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.KeySize;
import com.ibm.mapper.model.INode;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.plugin.TestBase;
import java.util.List;
import javax.annotation.Nonnull;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.RelatedCryptoMaterialType;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

/** Regression for #827: only the spec reaching generatePrivate can supply its size. */
class KeySpecAssignmentTest extends TestBase {
    private final CBOMOutputFile output = new CBOMOutputFile();

    @Test
    void leavesTheAlgorithmAndPrivateKeyUnsizedWhenAssignmentsDisagree() {
        // Swapping the branches must preserve the same algorithm and evidence.
        List<Component> components = scan("AmbiguousKeySpecTestFile.java");
        List<Component> algorithms = algorithms(components);
        assertThat(algorithms).extracting(Component::getName).containsExactly("DSA");
        Component dsa = algorithms.getFirst();
        assertThat(dsa.getCryptoProperties().getAlgorithmProperties().getParameterSetIdentifier())
                .isNull();
        assertThat(dsa.getEvidence().getOccurrences()).hasSize(7);

        // Preserve the key kind and its link even when the length is unknown.
        assertThat(components)
                .filteredOn(c ->
                        c.getCryptoProperties().getAssetType() == AssetType.RELATED_CRYPTO_MATERIAL)
                .extracting(c -> c.getCryptoProperties().getRelatedCryptoMaterialProperties())
                .hasSize(7)
                .allSatisfy(key -> {
                    assertThat(key.getType()).isEqualTo(RelatedCryptoMaterialType.PRIVATE_KEY);
                    assertThat(key.getAlgorithmRef()).isEqualTo(dsa.getBomRef());
                    assertThat(key.getSize()).isNull();
                });
    }

    @Test
    void keepsTheUniqueSizeAtEachRead() {
        // The saved alias and the first read retain the earlier value after reassignment.
        List<Component> algorithms = algorithms(scan("ReachingKeySpecTestFile.java"));
        assertThat(algorithms)
                .extracting(Component::getName)
                .containsExactlyInAnyOrder("DSA-5", "DSA-6");
        for (Component algorithm : algorithms) {
            List<Integer> lines =
                    algorithm.getName().equals("DSA-5") ? List.of(13, 19, 24) : List.of(17, 36, 48);
            assertThat(algorithm.getEvidence().getOccurrences())
                    .extracting(Occurrence::getLine)
                    .containsExactlyInAnyOrderElementsOf(lines);
        }
    }

    private static List<Component> algorithms(List<Component> components) {
        return components.stream()
                .filter(c -> c.getCryptoProperties().getAssetType() == AssetType.ALGORITHM)
                .toList();
    }

    private List<Component> scan(String fixture) {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/issues/" + fixture)
                .withChecks(this)
                .verifyIssues();
        return output.getBom().getComponents();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        // Conflicting sizes must be rejected before translation can discard one.
        assertThat(getStoresOfValueType(KeySize.class, detectionStore.getChildren()))
                .flatExtracting(DetectionStore::getDetectionValues)
                .hasSizeLessThanOrEqualTo(1);

        // Check the actual key material and its algorithm in the CBOM.
        output.add(nodes);
    }
}
