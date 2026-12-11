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
package com.ibm.plugin.rules.detection.bc.passwordhash;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.ParameterIdentifier;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.functionality.KeyDerivation;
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

class BcPasswordHashTest extends TestBase {

    @Test
    void test() {
        CheckVerifier.newVerifier()
                .onFile(
                        "src/test/files/rules/detection/bc/passwordhash/BcPasswordHashTestFile.java")
                .withChecks(this)
                .withClassPath(BouncyCastleJars.latestJar)
                .verifyIssues();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(KeyContext.class);
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        assertThat(detectionStore.getDetectionValues().get(0)).isInstanceOf(ValueAction.class);

        assertThat(nodes).hasSize(1);
        final INode node = nodes.get(0);
        assertThat(node.getKind()).isEqualTo(PasswordBasedKeyDerivationFunction.class);
        assertThat(node.getChildren().get(KeyDerivation.class)).isNotNull();

        switch (findingId) {
            case 0 -> {
                assertThat(node.asString()).isEqualTo("scrypt");
                assertThat(node.getChildren()).hasSize(3);
                assertThat(node.getChildren().get(SaltLength.class).asString()).isEqualTo("128");
                assertThat(node.getChildren().get(KeyLength.class).asString()).isEqualTo("256");
            }
            case 1 -> assertCost(detectionStore, node, "12");
            case 2 -> assertCost(detectionStore, node, "10");
            case 3, 4 -> {
                assertThat(
                                getStoreOfValueType(
                                        ParameterIdentifier.class, detectionStore.getChildren()))
                        .isNull();
                assertThat(node.asString()).isEqualTo("bcrypt");
                assertThat(node.getChildren()).hasSize(1);
            }
            case 5 -> {
                final DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> type =
                        getStoreOfValueType(
                                ParameterIdentifier.class, detectionStore.getChildren());
                assertThat(type).isNotNull();
                assertThat(type.getDetectionValues().get(0).asString()).isEqualTo("2");
                assertThat(node.asString()).isEqualTo("Argon2id");
                assertThat(node.getChildren().get(ParameterSetIdentifier.class).asString())
                        .isEqualTo("id");
            }
            case 6 -> {
                assertThat(node.asString()).isEqualTo("Argon2i");
                assertThat(node.getChildren().get(ParameterSetIdentifier.class).asString())
                        .isEqualTo("i");
            }
            default -> throw new IllegalStateException("Unexpected finding: " + findingId);
        }
    }

    private void assertCost(
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull INode node,
            @Nonnull String cost) {
        final DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> store =
                getStoreOfValueType(ParameterIdentifier.class, detectionStore.getChildren());
        assertThat(store).isNotNull();
        assertThat(store.getDetectionValues().get(0).asString()).isEqualTo(cost);
        assertThat(node.asString()).isEqualTo("bcrypt-" + cost);
        assertThat(node.getChildren().get(ParameterSetIdentifier.class).asString()).isEqualTo(cost);
    }
}
