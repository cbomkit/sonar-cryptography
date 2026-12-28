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
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

/** Regression for #852: a call through Map.get belongs to the value stored under that key. */
class MapReceiverTest extends TestBase {
    private final CBOMOutputFile output = new CBOMOutputFile();

    @Test
    void reportsTheSizeAndCurveAtTheirGenerators() {
        // Check the inventory findings and the resulting CBOM.
        List<Component> components = scan("MapReceiverTestFile.java");
        Map<String, Component> algorithms = algorithms(components);
        assertThat(algorithms).containsOnlyKeys("RSA-3072", "EC", "EC-secp256r1");
        Component ec = algorithms.get("EC-secp256r1");
        assertThat(ec.getCryptoProperties().getAlgorithmProperties().getCurve())
                .isEqualTo("secp256r1");

        // The RSA algorithm and its key must agree on the size.
        Component rsa = algorithms.get("RSA-3072");
        assertLine(rsa, 8);
        assertThat(rsa.getCryptoProperties().getAlgorithmProperties().getParameterSetIdentifier())
                .isEqualTo("3072");
        assertThat(components)
                .filteredOn(c ->
                        c.getCryptoProperties().getAssetType() == AssetType.RELATED_CRYPTO_MATERIAL)
                .extracting(c -> c.getCryptoProperties().getRelatedCryptoMaterialProperties())
                .filteredOn(key -> rsa.getBomRef().equals(key.getAlgorithmRef()))
                .singleElement()
                .satisfies(key -> assertThat(key.getSize()).isEqualTo(3072));
    }

    @Test
    void keepsSizesOnTheRightMapKeyAndWrite() {
        // Each explicit size belongs to just one factory, even across an overwrite.
        Map<String, Component> algorithms = algorithms(scan("MapReceiverIsolationTestFile.java"));
        assertThat(algorithms)
                .containsOnlyKeys("RSA-2048", "RSA-4096", "RSA-3072", "RSA-8192", "RSA");
        assertLine(algorithms.get("RSA-2048"), 10);
        assertLine(algorithms.get("RSA-4096"), 12);
        assertLine(algorithms.get("RSA-3072"), 16);
        assertLine(algorithms.get("RSA-8192"), 83);

        // Every other standalone finding must remain unsized.
        assertThat(algorithms.get("RSA").getEvidence().getOccurrences()).hasSize(9);
    }

    private static void assertLine(Component algorithm, int line) {
        assertThat(algorithm.getEvidence().getOccurrences())
                .extracting(Occurrence::getLine)
                .containsExactly(line);
    }

    private static Map<String, Component> algorithms(List<Component> components) {
        return components.stream()
                .filter(c -> c.getCryptoProperties().getAssetType() == AssetType.ALGORITHM)
                .collect(Collectors.toMap(Component::getName, Function.identity()));
    }

    private List<Component> scan(String fixture) {
        // Verify the inventory markers before inspecting the generated components.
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
        // Catch duplicate initializations before the CBOM merges occurrences.
        assertThat(detectionStore.getChildrenForMethod())
                .flatExtracting(DetectionStore::getDetectionValues)
                .filteredOn(KeySize.class::isInstance)
                .hasSizeLessThanOrEqualTo(1);

        // Collect the translated findings for the component and evidence checks.
        output.add(nodes);
    }
}
