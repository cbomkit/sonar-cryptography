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
package com.ibm.plugin.rules.detection.jca.kdf;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.KeyDerivationFunctionContext;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyDerivationFunction;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.functionality.KeyDerivation;
import com.ibm.plugin.TestBase;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledForJreRange;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

// SonarJava resolves the final KDF API against the JDK running the test.
@EnabledForJreRange(minVersion = 25)
class JcaKDFGetInstanceTest extends TestBase {

    @Test
    void derivesTheDigestFromTheFactoryNameAcrossAllOverloads() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/jca/kdf/JcaKDFGetInstanceTestFile.java")
                .withChecks(this)
                .verifyIssues();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        assertThat(detectionStore.getDetectionValueContext())
                .isInstanceOf(KeyDerivationFunctionContext.class);
        IValue<Tree> value = detectionStore.getDetectionValues().getFirst();
        assertThat(value).isInstanceOf(Algorithm.class);
        final String digest =
                switch (value.asString()) {
                    case "HKDF-SHA256" -> "SHA-256";
                    case "HKDF-SHA384", "hkdf-sha384" -> "SHA-384";
                    case "HKDF-SHA512" -> "SHA-512";
                    default -> throw new AssertionError(value.asString());
                };

        assertThat(nodes).hasSize(1);
        INode node = nodes.getFirst();
        assertThat(node.is(KeyDerivationFunction.class)).isTrue();
        assertThat(node.asString()).isEqualTo("HKDF-" + digest);
        assertThat(node.hasChildOfType(MessageDigest.class)).map(INode::asString).contains(digest);
        assertThat(node.hasChildOfType(KeyDerivation.class)).isPresent();
        assertThat(node.hasChildOfType(KeyLength.class)).isEmpty();
    }
}
