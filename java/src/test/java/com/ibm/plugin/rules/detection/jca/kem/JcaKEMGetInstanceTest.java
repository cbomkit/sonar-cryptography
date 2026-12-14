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
package com.ibm.plugin.rules.detection.jca.kem;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.KeyAction;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.plugin.TestBase;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class JcaKEMGetInstanceTest extends TestBase {

    @Test
    void reportsOnlyObservedOperationsWithoutAssumingAParameterSet() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/jca/kem/JcaKEMGetInstanceTestFile.java")
                .withChecks(this)
                .verifyIssues();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(KeyContext.class);
        IValue<Tree> value = detectionStore.getDetectionValues().getFirst();
        assertThat(value).isInstanceOf(Algorithm.class);
        assertThat(nodes).hasSize(1);
        INode node = nodes.getFirst();
        assertThat(node.is(KeyEncapsulationMechanism.class)).isTrue();
        assertThat(node.asString()).isEqualTo(value.asString());
        assertThat(node.hasChildOfType(ParameterSetIdentifier.class)).isEmpty();
        assertThat(node.hasChildOfType(Oid.class)).isEmpty();
        assertThat(node.hasChildOfType(KeyGeneration.class)).isEmpty();
        switch (findingId) {
            case 0 ->
                    assertThat(node.getChildren())
                            .doesNotContainKeys(Encapsulate.class, Decapsulate.class);
            case 1 -> {
                assertThat(detectionStore.getChildrenForMethod())
                        .flatExtracting(DetectionStore::getDetectionValues)
                        .filteredOn(KeyAction.class::isInstance)
                        .extracting(IValue::asString)
                        .containsExactlyInAnyOrder("ENCAPSULATION", "DECAPSULATION");
                assertThat(node.getChildren()).containsKeys(Encapsulate.class, Decapsulate.class);
            }
            case 2 ->
                    assertThat(node.getChildren())
                            .containsKey(Encapsulate.class)
                            .doesNotContainKey(Decapsulate.class);
            default -> throw new AssertionError("Unexpected finding: " + findingId);
        }
    }
}
