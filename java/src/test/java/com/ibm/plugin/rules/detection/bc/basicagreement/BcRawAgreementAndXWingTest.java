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
package com.ibm.plugin.rules.detection.bc.basicagreement;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.context.PRNGContext;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Encapsulate;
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

class BcRawAgreementAndXWingTest extends TestBase {

    private final List<String> seen = new ArrayList<>();

    @Test
    void test() {
        CheckVerifier.newVerifier()
                .onFile(
                        "src/test/files/rules/detection/bc/basicagreement/BcRawAgreementAndXWingTestFile.java")
                .withChecks(this)
                .withClassPath(BouncyCastleJars.latestJar)
                .verifyIssues();
        assertThat(seen)
                .containsExactlyInAnyOrder(
                        "X25519Agreement",
                        "X448Agreement",
                        "XWingKEMGenerator",
                        "XWingKEMExtractor");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(detectionStore.getDetectionValueContext())
                .isInstanceOf(KeyContext.class)
                .isNotInstanceOf(PRNGContext.class);
        assertThat(nodes).hasSize(1);
        final INode node = nodes.get(0);

        final String detected = detectionStore.getDetectionValues().get(0).asString();
        seen.add(detected);
        switch (detected) {
            case "X25519Agreement" -> {
                assertThat(node.getKind()).isEqualTo(KeyAgreement.class);
                assertThat(node.asString()).isEqualTo("x25519");
                assertThat(node.getChildren().get(EllipticCurve.class).asString())
                        .isEqualTo("Curve25519");
                assertThat(node.getChildren().get(Oid.class).asString()).isEqualTo("1.3.101.110");
            }
            case "X448Agreement" -> {
                assertThat(node.getKind()).isEqualTo(KeyAgreement.class);
                assertThat(node.asString()).isEqualTo("x448");
                assertThat(node.getChildren().get(EllipticCurve.class).asString())
                        .isEqualTo("Curve448");
                assertThat(node.getChildren().get(Oid.class).asString()).isEqualTo("1.3.101.111");
            }
            case "XWingKEMGenerator" -> {
                assertXWing(node);
                assertThat(node.getChildren().get(Encapsulate.class)).isNotNull();
                assertThat(node.getChildren().get(Decapsulate.class)).isNull();
            }
            case "XWingKEMExtractor" -> {
                assertXWing(node);
                assertThat(node.getChildren().get(Decapsulate.class)).isNotNull();
                assertThat(node.getChildren().get(Encapsulate.class)).isNull();
            }
            default -> throw new IllegalStateException("Unexpected finding: " + findingId);
        }
    }

    private static void assertXWing(@Nonnull INode node) {
        assertThat(node.getKind()).isEqualTo(KeyEncapsulationMechanism.class);
        assertThat(node.asString()).isEqualTo("X-Wing");
        assertThat(node.getChildren().get(Oid.class).asString())
                .isEqualTo("1.3.6.1.4.1.62253.25722");
    }
}
