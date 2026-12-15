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
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.KeyAction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.plugin.TestBase;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class JcaKEMGetInstanceParameterSetTest extends TestBase {

    @Test
    void keepsParameterSetsAndOperationsOnTheirOwnReceivers() {
        CheckVerifier.newVerifier()
                .onFile(
                        "src/test/files/rules/detection/jca/kem/JcaKEMGetInstanceParameterSetTestFile.java")
                .withChecks(this)
                .verifyIssues();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        INode node = nodes.getFirst();
        assertThat(node.is(KeyEncapsulationMechanism.class)).isTrue();
        final String parameterSet =
                switch (findingId) {
                    case 0, 2 -> "1024";
                    case 1 -> "512";
                    case 3 -> "768";
                    default -> throw new AssertionError("Unexpected finding: " + findingId);
                };
        assertThat(node.asString()).isEqualTo("ML-KEM-" + parameterSet);
        assertThat(node.hasChildOfType(ParameterSetIdentifier.class))
                .map(INode::asString)
                .contains(parameterSet);

        final boolean decapsulates = findingId == 2;
        assertThat(detectionStore.getChildrenForMethod())
                .flatExtracting(DetectionStore::getDetectionValues)
                .filteredOn(KeyAction.class::isInstance)
                .extracting(IValue::asString)
                .containsExactly(decapsulates ? "DECAPSULATION" : "ENCAPSULATION");
        assertThat(node.hasChildOfType(Encapsulate.class).isPresent()).isEqualTo(!decapsulates);
        assertThat(node.hasChildOfType(Decapsulate.class).isPresent()).isEqualTo(decapsulates);
    }
}
