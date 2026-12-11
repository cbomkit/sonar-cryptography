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
package com.ibm.plugin.rules.detection.bc.signer;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Oid;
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
 * Bouncy Castle 1.82 copied the ML-DSA, ML-KEM and SLH-DSA classes from {@code pqc.crypto} into
 * {@code crypto.generators}, {@code crypto.signers} and {@code crypto.params}; both are detected.
 */
class BcRelocatedPQCTest extends TestBase {

    private final List<String> seen = new ArrayList<>();

    @Test
    void test() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/bc/signer/BcRelocatedPQCTestFile.java")
                .withChecks(this)
                .withClassPath(BouncyCastleJars.testDependencyJar())
                .verifyIssues();
        assertThat(seen).containsExactlyInAnyOrder("ML-DSA-44", "SLH-DSA-SHA2-192f");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        final INode node = nodes.get(0);
        assertThat(node.getKind()).isEqualTo(Signature.class);
        seen.add(node.asString());
        switch (node.asString()) {
            case "ML-DSA-44" -> {
                assertThat(node.getChildren().get(KeyGeneration.class)).isNotNull();
                assertThat(node.getChildren().get(Oid.class).asString())
                        .isEqualTo("2.16.840.1.101.3.4.3.17");
            }
            case "SLH-DSA-SHA2-192f" -> {
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
                assertThat(node.getChildren().get(Oid.class).asString())
                        .isEqualTo("2.16.840.1.101.3.4.3.23");
            }
            default -> throw new IllegalStateException("Unexpected finding: " + node.asString());
        }
    }
}
