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
package com.ibm.plugin.rules.detection.bc.aeadcipher;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.IValue;
import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.model.AuthenticatedEncryption;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.TagLength;
import com.ibm.plugin.TestBase;
import com.ibm.plugin.rules.detection.bc.BouncyCastleJars;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class InlineCipherContextTest extends TestBase {
    public InlineCipherContextTest() {
        super(RuleSets.rulesOf(BcGCMBlockCipher.class));
    }

    @Test
    void eachContextKeepsItsInlineEngineAndOwnTagLength() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/bc/aeadcipher/InlineCipherContext.java")
                .withChecks(this)
                .withClassPath(BouncyCastleJars.latestJar)
                .verifyIssues();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> store,
            @Nonnull List<INode> nodes) {
        // The first argument's child rule visits only the engine supplied at this call site.
        var engines =
                store.getChildrenForParameterWithId(0).orElseThrow().stream()
                        .flatMap(child -> child.getDetectionValues().stream())
                        .map(IValue::asString)
                        .toList();
        assertThat(nodes).singleElement().isInstanceOf(AuthenticatedEncryption.class);
        INode cipher = nodes.getFirst();

        // Only the AES context is initialized with an explicit authentication tag length.
        if (cipher.asString().equals("AES-GCM")) {
            assertThat(engines).containsExactly("AESEngine");
            assertThat(cipher.hasChildOfType(TagLength.class)).map(INode::asString).contains("96");
        } else {
            assertThat(cipher.asString()).isEqualTo("SM4-GCM");
            assertThat(engines).containsExactly("SM4Engine");
            assertThat(cipher.hasChildOfType(TagLength.class)).isEmpty();
        }
    }
}
