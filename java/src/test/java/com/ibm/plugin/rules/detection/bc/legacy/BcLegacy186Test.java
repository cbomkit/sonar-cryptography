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
package com.ibm.plugin.rules.detection.bc.legacy;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.plugin.TestBase;
import com.ibm.plugin.rules.detection.bc.BouncyCastleJars;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Bouncy Castle moved BIKE and SPHINCS+ under {@code pqc.legacy} in 1.84 and Dilithium in 1.86.
 * Each moved class is detected in 1.86, and maps to the same algorithm as before the move.
 */
class BcLegacy186Test extends TestBase {

    private final List<String> seen = new ArrayList<>();

    @Test
    void test() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/bc/legacy/BcLegacy186TestFile.java")
                .withChecks(this)
                .withClassPath(BouncyCastleJars.release("1.86"))
                .verifyIssues();
        assertThat(seen)
                .containsExactlyInAnyOrder(
                        "BIKEKeyPairGenerator",
                        "DilithiumKeyPairGenerator",
                        "SPHINCSPlusKeyPairGenerator",
                        "DilithiumSigner",
                        "SPHINCSPlusSigner",
                        "BIKEKEMGenerator",
                        "BIKEKEMExtractor");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        final INode node = nodes.get(0);
        final String detected = detectionStore.getDetectionValues().get(0).asString();
        seen.add(detected);
        // no key parameters are followed here: no parameter set may be reported
        assertThat(node.getChildren().get(ParameterSetIdentifier.class)).isNull();
        switch (detected) {
            case "BIKEKeyPairGenerator" ->
                    assertNode(node, KeyEncapsulationMechanism.class, "BIKE", KeyGeneration.class);
            case "DilithiumKeyPairGenerator" ->
                    assertNode(node, Signature.class, "Dilithium", KeyGeneration.class);
            // as for the pqc.crypto class, SPHINCS+ is still reported under the SLH-DSA name
            case "SPHINCSPlusKeyPairGenerator" ->
                    assertNode(node, Signature.class, "SLH-DSA", KeyGeneration.class);
            case "DilithiumSigner" -> assertNode(node, Signature.class, "Dilithium", Sign.class);
            case "SPHINCSPlusSigner" -> assertNode(node, Signature.class, "SLH-DSA", Sign.class);
            case "BIKEKEMGenerator" ->
                    assertNode(node, KeyEncapsulationMechanism.class, "BIKE", Encapsulate.class);
            case "BIKEKEMExtractor" ->
                    assertNode(node, KeyEncapsulationMechanism.class, "BIKE", Decapsulate.class);
            default -> throw new IllegalStateException("Unexpected finding: " + detected);
        }
    }

    private static void assertNode(
            @Nonnull INode node,
            @Nonnull Class<? extends INode> kind,
            @Nonnull String name,
            @Nonnull Class<? extends INode> functionality) {
        assertThat(node.getKind()).isEqualTo(kind);
        assertThat(node.asString()).isEqualTo(name);
        assertThat(node.getChildren().get(functionality)).isNotNull();
    }
}
