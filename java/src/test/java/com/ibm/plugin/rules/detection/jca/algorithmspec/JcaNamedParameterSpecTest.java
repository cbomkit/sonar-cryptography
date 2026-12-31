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
package com.ibm.plugin.rules.detection.jca.algorithmspec;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Signature;
import com.ibm.plugin.TestBase;
import java.util.List;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledForJreRange;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class JcaNamedParameterSpecTest extends TestBase {

    private List<String> expectedAlgorithms = List.of();

    @Test
    void readsTheParameterSetFromTheName() {
        expectedAlgorithms =
                List.of("ML-KEM-1024", "ML-DSA-87", "ML-KEM-512", "ML-KEM-768", "ML-KEM", "XDH");
        verify("JcaNamedParameterSpecTestFile.java");
    }

    @Test
    void readsOnlyTheValueThatReachesTheCall() {
        expectedAlgorithms =
                List.of(
                        "ML-DSA-87", // reassigned
                        "ML-DSA-87", // reassignedWithRandom
                        "ML-DSA-87", // reassignedAfterwards
                        "ML-DSA", // reassignedInBranch
                        "ML-DSA-87", // reassignedName
                        "ML-DSA", // reassignedNameInBranch
                        "ML-DSA", // appendedName
                        "ML-DSA", // chosen
                        "ML-KEM", // propertyWithFallback
                        "ML-KEM", // propertyWithFallbackInVariable
                        "ML-DSA-87", // alias
                        "ML-DSA-65", // constantField
                        "ML-DSA-65", // qualifiedConstantField
                        "ML-DSA-65", // constantName
                        "ML-DSA", // mutableField
                        "ML-DSA", // reassignedInLoop
                        "ML-DSA", // reassignedInTry
                        "ML-DSA-87", // assignedOnce
                        "ML-DSA", // mutableName
                        "ML-DSA", // produced
                        "ML-DSA"); // parameter
        verify("JcaNamedParameterSpecValueTestFile.java");
    }

    // SonarJava resolves the constants, added in JDK 24, against the JDK running the test.
    @Test
    @EnabledForJreRange(minVersion = 25)
    void readsTheParameterSetFromTheConstants() {
        expectedAlgorithms =
                List.of(
                        "ML-KEM-512",
                        "ML-KEM-768",
                        "ML-KEM-1024",
                        "ML-DSA-44",
                        "ML-DSA-65",
                        "ML-DSA-87",
                        "ML-KEM-768",
                        "ML-KEM-1024");
        verify("JcaNamedParameterSpecConstantsTestFile.java");
    }

    private void verify(@Nonnull String fileName) {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/jca/algorithmspec/" + fileName)
                .withChecks(this)
                .verifyIssues();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        INode key = nodes.getFirst();
        assertThat(key).isInstanceOf(Key.class);
        assertThat(key.hasChildOfType(ParameterSetIdentifier.class)).isEmpty();
        assertThat(
                        Stream.of(
                                        KeyEncapsulationMechanism.class,
                                        Signature.class,
                                        KeyAgreement.class)
                                .flatMap(kind -> key.hasChildOfType(kind).stream())
                                .map(INode::asString))
                .containsExactly(expectedAlgorithms.get(findingId));
    }
}
