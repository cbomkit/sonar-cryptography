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
package com.ibm.plugin.rules.detection.bc.signer;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.plugin.TestBase;
import com.ibm.plugin.rules.detection.bc.BouncyCastleJars;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.FieldSource;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class BcEdDSATest extends TestBase {
    @ParameterizedTest
    @FieldSource("com.ibm.plugin.rules.detection.bc.BouncyCastleJars#RELEASES")
    void test(String release) {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/bc/signer/BcEdDSATestFile.java")
                .withChecks(this)
                .withClassPath(BouncyCastleJars.release(release))
                .verifyIssues();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        INode signature = nodes.getFirst();
        assertThat(signature.getKind()).isEqualTo(Signature.class);
        // Findings follow the file: Ed25519 signs 8 times and verifies 8 times, then Ed448 signs
        // 6 times and verifies 6 times, then the static import signs with Ed25519.
        boolean ed448 = findingId >= 16 && findingId < 28;
        boolean verifies =
                (findingId >= 8 && findingId < 16) || (findingId >= 22 && findingId < 28);
        assertThat(signature.asString()).isEqualTo(ed448 ? "Ed448" : "Ed25519");
        assertThat(signature.hasChildOfType(Sign.class).isPresent()).isEqualTo(!verifies);
        assertThat(signature.hasChildOfType(Verify.class).isPresent()).isEqualTo(verifies);
    }
}
