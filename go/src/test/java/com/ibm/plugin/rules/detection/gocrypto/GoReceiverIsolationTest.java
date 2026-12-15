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
package com.ibm.plugin.rules.detection.gocrypto;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.language.go.GoScanContext;
import com.ibm.engine.model.IValue;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.PseudorandomNumberGenerator;
import com.ibm.mapper.model.functionality.Generate;
import com.ibm.plugin.TestBase;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.go.symbols.Symbol;
import org.sonar.go.testing.GoVerifier;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.checks.GoCheck;

class GoReceiverIsolationTest extends TestBase {
    private final List<String> modes = new ArrayList<>();

    @Test
    void isolatesInlineAndAssignedReceiversAndRepeatedFactories() {
        GoVerifier.verify("rules/detection/gocrypto/ReceiverIsolation.go", this);
        assertThat(modes).containsExactly("GCM", "CTR", "GCM");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<GoCheck, Tree, Symbol, GoScanContext> store,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        var children = nodes.getFirst().getChildren();
        var actions =
                store.getChildrenForMethod().stream()
                        .flatMap(child -> child.getActionValue().stream())
                        .map(IValue::asString)
                        .toList();
        switch (store.getDetectionValues().getFirst().asString()) {
            case "P256" -> {
                assertThat(actions).containsExactly("PRIVATE_KEY_GENERATION");
                assertThat(children.get(Generate.class).getChildren())
                        .containsKey(PseudorandomNumberGenerator.class);
            }
            case "X25519" -> {
                assertThat(actions).containsExactly("PUBLIC_KEY_GENERATION");
                assertThat(children.get(Generate.class).getChildren())
                        .doesNotContainKey(PseudorandomNumberGenerator.class);
            }
            case "P384", "P521" -> assertThat(actions).isEmpty();
            case "AES" -> {
                String mode = children.get(Mode.class).asString();
                assertThat(actions).containsExactly(mode);
                modes.add(mode);
            }
            default -> throw new AssertionError(nodes);
        }
    }
}
