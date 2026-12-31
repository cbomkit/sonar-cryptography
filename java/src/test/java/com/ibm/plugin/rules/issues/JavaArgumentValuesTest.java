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
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.InitializationVectorLength;
import com.ibm.mapper.model.KeyLength;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.plugin.TestBase;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class JavaArgumentValuesTest extends TestBase {
    private final List<INode> findings = new ArrayList<>();

    @Test
    void onlyUsesSizesKnownAtTheCall() {
        // The field name and the original five bytes must not contribute a length.
        List<String> algorithms = scan("KeySizeSourceTestFile.java");
        assertThat(findings)
                .extracting(node ->
                        node.hasChildOfType(KeyLength.class).map(INode::asString).orElse(null))
                .containsExactly(null, null, "3072", "128", "256", "192", null, null, null);

        // Verify that the key sizes reach the corresponding algorithm components.
        assertThat(algorithms)
                .containsExactlyInAnyOrder(
                        "RSA", "RSA-3072", "AES-128", "AES-256", "AES-192", "AES");
    }

    @Test
    void omitsUnprovenLengthsEvenWhenAnEarlierArraySizeIsKnown() {
        // All five calls should contribute to a single unsized AES component.
        assertThat(scan("AmbiguousArraySizeTestFile.java")).containsExactly("AES");

        // Check each finding before duplicate components are merged.
        assertThat(findings)
                .hasSize(5)
                .allSatisfy(node -> assertThat(node.hasChildOfType(KeyLength.class)).isEmpty());
    }

    @Test
    void keepsTheArraySizeReachingEachRead() {
        // The same algorithm can have several known key sizes in the output.
        assertThat(scan("ReachingArraySizeTestFile.java"))
                .containsExactlyInAnyOrder("AES-128", "AES-192", "AES-256");

        // An alias keeps the length at the time of the copy.
        assertThat(findings)
                .extracting(node ->
                        node.hasChildOfType(KeyLength.class).map(INode::asString).orElse(null))
                .containsExactly("128", "192", "128", "256", "256", "192", "128", "256");
    }

    @Test
    void resolvesArrayLengthAndStringBytesFromTheCaller() {
        // The caller supplies both the string used as a key and the IV array.
        assertThat(scan("CallerArrayLengthTestFile.java"))
                .containsExactlyInAnyOrder("AES-GCM", "AES-128");

        // The caller hook publishes the IV length separately from the cipher.
        assertThat(findings)
                .filteredOn(InitializationVectorLength.class::isInstance)
                .extracting(INode::asString)
                .containsExactly("96");
    }

    @Test
    void ignoresBlankNamesFromLiteralsAndCallers() {
        assertThat(scan("BlankAlgorithmTestFile.java")).containsExactly("AES");
    }

    private List<String> scan(String file) {
        // Check the rule findings before the output merges repeated occurrences.
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/issues/" + file)
                .withChecks(this)
                .verifyIssues();

        // Inspect the names a CBOM consumer sees.
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(findings);
        return output.getBom().getComponents().stream()
                .filter(c -> c.getCryptoProperties().getAssetType() == AssetType.ALGORITHM)
                .map(Component::getName)
                .toList();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        findings.addAll(nodes);
    }
}
