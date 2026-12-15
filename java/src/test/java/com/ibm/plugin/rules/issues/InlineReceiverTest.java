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
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.KeySize;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.plugin.TestBase;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

/** Regression for #684: only dependent calls on the same receiver contribute to a finding. */
class InlineReceiverTest extends TestBase {
    @Test
    void keepsKeySizesAndOperationsOnTheirOwnReceivers() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/issues/InlineReceiverTestFile.java")
                .withChecks(this)
                .verifyIssues();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        final INode node = nodes.getFirst();
        switch (findingId) {
            case 0, 4 -> assertKey(detectionStore, node, "HmacSHA256", "384");
            case 1, 5 -> assertKey(detectionStore, node, "AES", null);
            case 2, 8 -> assertKey(detectionStore, node, "AES", "128");
            case 3 -> assertKey(detectionStore, node, "HmacSHA256", "256");
            case 6 ->
                    assertThat(node.getChildren())
                            .containsKey(Verify.class)
                            .doesNotContainKey(Sign.class);
            case 7 ->
                    assertThat(node.getChildren())
                            .containsKey(Sign.class)
                            .doesNotContainKey(Verify.class);
            case 9 -> assertKey(detectionStore, node, "AES", "192");
            default -> throw new AssertionError("Unexpected finding: " + findingId);
        }
    }

    private void assertKey(
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> store,
            @Nonnull INode key,
            @Nonnull String algorithm,
            @Nullable String size) {
        assertThat(store.getDetectionValues())
                .extracting(IValue::asString)
                .containsExactly(algorithm);
        final Optional<String> expected = Optional.ofNullable(size);
        assertThat(store.getChildrenForMethod())
                .flatExtracting(DetectionStore::getDetectionValues)
                .filteredOn(KeySize.class::isInstance)
                .extracting(IValue::asString)
                .containsExactlyElementsOf(expected.stream().toList());
        assertThat(key.hasChildOfType(KeyLength.class).map(INode::asString)).isEqualTo(expected);
    }
}
