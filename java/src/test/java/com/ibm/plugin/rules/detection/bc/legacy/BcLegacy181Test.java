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
import com.ibm.mapper.model.AuthenticatedEncryption;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.InitializationVectorLength;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.functionality.Encrypt;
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
 * Two rules that matched no release before: {@code ISAPEngine} was matched as {@code IsapEngine},
 * and {@code NTRUEngine} under {@code crypto.engines}, where it never was; it lived in {@code
 * pqc.legacy.crypto.ntru} until Bouncy Castle 1.82 removed it.
 */
class BcLegacy181Test extends TestBase {

    private final List<String> seen = new ArrayList<>();

    @Test
    void test() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/bc/legacy/BcLegacy181TestFile.java")
                .withChecks(this)
                .withClassPath(BouncyCastleJars.release("1.81"))
                .verifyIssues();
        assertThat(seen).containsExactlyInAnyOrder("ISAPEngine", "NTRUEngine");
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
        assertThat(node.getChildren().get(Encrypt.class)).isNotNull();
        assertThat(node.getChildren().get(Unknown.class)).isNull();
        switch (detected) {
            case "ISAPEngine" -> {
                assertThat(node.getKind()).isEqualTo(AuthenticatedEncryption.class);
                assertThat(node.asString()).isEqualTo("Isap-A-128a");
                assertThat(node.getChildren().get(KeyLength.class).asString()).isEqualTo("128");
                assertThat(node.getChildren().get(InitializationVectorLength.class).asString())
                        .isEqualTo("192");
            }
            case "NTRUEngine" -> {
                assertThat(node.getKind()).isEqualTo(PublicKeyEncryption.class);
                assertThat(node.asString()).isEqualTo("NTRUEncrypt");
            }
            default -> throw new IllegalStateException("Unexpected finding: " + detected);
        }
    }
}
