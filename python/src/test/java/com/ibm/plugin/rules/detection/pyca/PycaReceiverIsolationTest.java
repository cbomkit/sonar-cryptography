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
package com.ibm.plugin.rules.detection.pyca;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.IValue;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.plugin.TestBase;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PycaReceiverIsolationTest extends TestBase {
    private final List<List<String>> actions = new ArrayList<>();
    private final List<INode> findings = new ArrayList<>();

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> store,
            @Nonnull List<INode> nodes) {
        actions.add(
                store.getChildrenForMethod().stream()
                        .flatMap(child -> child.getDetectionValues().stream())
                        .map(IValue::asString)
                        .toList());
        assertThat(nodes).hasSize(1);
        findings.add(nodes.getFirst());
    }

    @Test
    void followsOnlyTheKeyUsedAsReceiverOrToConstructTheCipher() {
        PythonCheckVerifier.verify(
                "src/test/files/rules/detection/pyca/ReceiverIsolation.py", this);
        assertThat(actions)
                .containsExactly(
                        List.of("SIGN"),
                        List.of("DECRYPT"),
                        List.of(),
                        List.of("SIGN"),
                        List.of("DECRYPT"),
                        List.of("ENCRYPT"),
                        List.of("DECRYPT"),
                        List.of());
        for (int index : List.of(0, 3)) {
            var signer = findings.get(index).getChildren();
            assertThat(signer).containsKey(Sign.class).doesNotContainKey(Decrypt.class);
            assertThat(signer.get(Signature.class).asString()).isEqualTo("RSA-PKCS1-1.5-SHA-256");
        }
        for (int index : List.of(1, 4, 6)) {
            assertThat(findings.get(index).getChildren())
                    .containsKey(Decrypt.class)
                    .doesNotContainKeys(Sign.class, Signature.class, Encrypt.class);
        }
        assertThat(findings.get(5).getChildren())
                .containsKey(Encrypt.class)
                .doesNotContainKey(Decrypt.class);
        for (int index : List.of(2, 7)) {
            assertThat(findings.get(index).getChildren())
                    .doesNotContainKeys(Sign.class, Signature.class, Encrypt.class, Decrypt.class);
        }
    }
}
