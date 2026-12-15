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
package com.ibm.plugin.rules.detection.gocrypto;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.language.go.GoScanContext;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.SignatureAction;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.PseudorandomNumberGenerator;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.plugin.TestBase;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.go.symbols.Symbol;
import org.sonar.go.testing.GoVerifier;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.checks.GoCheck;

class GoArgumentIsolationTest extends TestBase {
    private final List<String> signatures = new ArrayList<>();

    public GoArgumentIsolationTest() {
        super(RuleSets.rulesOf(GoCryptoECDSA.class));
    }

    @Test
    void keepsBothKeysSeparateAndSignsWithTheSecond() {
        GoVerifier.verify("rules/detection/gocrypto/ArgumentIsolation.go", this);
        assertThat(signatures).containsExactly("ECDSA-secp256r1");
    }

    @Test
    void followsTheValueAtEachUseAndAtEachAliasAssignment() {
        GoVerifier.verify("rules/detection/gocrypto/ArgumentAssignments.go", this);
        assertThat(signatures)
                .containsExactly(
                        "ECDSA-secp256r1",
                        "ECDSA-secp521r1",
                        "ECDSA-secp256r1",
                        "ECDSA-secp256r1",
                        "ECDSA-secp521r1");
    }

    @Test
    void readsThePointeeAtDereferenceAndKeepsCopiesIndependent() {
        GoVerifier.verify("rules/detection/gocrypto/PointerArguments.go", this);
        assertThat(signatures)
                .containsExactly("ECDSA-secp256r1", "ECDSA-secp256r1", "ECDSA-secp521r1", "SIGN");
    }

    @Test
    void leavesConditionalAndUnresolvedKeysWithoutACurve() {
        GoVerifier.verify("rules/detection/gocrypto/UnresolvedArguments.go", this);
        assertThat(signatures).hasSize(4).containsOnly("SIGN");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<GoCheck, Tree, Symbol, GoScanContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        INode node = nodes.getFirst();
        var key = detectionStore;
        if (detectionStore.getDetectionValueContext() instanceof SignatureContext) {
            assertThat(detectionStore.getDetectionValues())
                    .singleElement()
                    .isInstanceOf(SignatureAction.class);
            signatures.add(node.asString());
            var keys = detectionStore.getChildrenForParameterWithId(1).orElseThrow();
            assertThat(keys).hasSize(1);
            key = keys.getFirst();
            if (key.getDetectionValues().isEmpty()) {
                assertThat(key.getChildren()).isEmpty();
                assertThat(node.getKind()).isEqualTo(Sign.class);
                assertThat(node.getChildren()).doesNotContainKey(EllipticCurve.class);
                return;
            }
            assertThat(node.getChildren().get(Sign.class).asString()).isEqualTo("SIGN");
        }
        assertThat(key.getDetectionValueContext()).isInstanceOf(KeyContext.class);
        assertThat(key.getDetectionValues()).extracting(IValue::asString).containsExactly("ECDSA");
        assertThat(node.getKind()).isEqualTo(Signature.class);
        String curve = node.getChildren().get(EllipticCurve.class).asString();
        assertThat(node.asString()).isEqualTo("ECDSA-" + curve);
        assertThat(node.getChildren().get(PseudorandomNumberGenerator.class).asString())
                .isEqualTo("NATIVEPRNG");
        assertThat(key.getChildren())
                .flatExtracting(DetectionStore::getDetectionValues)
                .extracting(IValue::asString)
                .containsExactly(curve.equals("secp256r1") ? "P-256" : "P-521", "NATIVEPRNG");
    }
}
