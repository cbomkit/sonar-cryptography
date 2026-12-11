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
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Signature;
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
 * Bouncy Castle moved Picnic and Rainbow under {@code pqc.legacy} in 1.84 and removed them in 1.86.
 * Each moved class is detected in 1.85, and maps to the same algorithm as before the move.
 */
class BcLegacy185Test extends TestBase {

    private final List<String> seen = new ArrayList<>();

    @Test
    void test() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/bc/legacy/BcLegacy185TestFile.java")
                .withChecks(this)
                .withClassPath(BouncyCastleJars.release("1.85"))
                .verifyIssues();
        assertThat(seen)
                .containsExactlyInAnyOrder(
                        "PicnicKeyPairGenerator",
                        "RainbowKeyPairGenerator",
                        "PicnicSigner",
                        "RainbowSigner");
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
        assertThat(node.getKind()).isEqualTo(Signature.class);
        assertThat(node.getChildren().get(ParameterSetIdentifier.class)).isNull();
        switch (detected) {
            case "PicnicKeyPairGenerator" -> assertNode(node, "Picnic", KeyGeneration.class);
            case "RainbowKeyPairGenerator" -> assertNode(node, "Rainbow", KeyGeneration.class);
            case "PicnicSigner" -> assertNode(node, "Picnic", Sign.class);
            case "RainbowSigner" -> assertNode(node, "Rainbow", Sign.class);
            default -> throw new IllegalStateException("Unexpected finding: " + detected);
        }
    }

    private static void assertNode(
            @Nonnull INode node,
            @Nonnull String name,
            @Nonnull Class<? extends INode> functionality) {
        assertThat(node.asString()).isEqualTo(name);
        assertThat(node.getChildren().get(functionality)).isNotNull();
    }
}
