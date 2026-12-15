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
import com.ibm.engine.model.KeySize;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.plugin.TestBase;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.go.symbols.Symbol;
import org.sonar.go.testing.GoVerifier;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.checks.GoCheck;

class GoCryptoRSASignPSSTest extends TestBase {

    public GoCryptoRSASignPSSTest() {
        super(RuleSets.rulesOf(GoCryptoRSA.class));
    }

    @Test
    void test() {
        GoVerifier.verify("rules/detection/gocrypto/GoCryptoRSASignPSSTestFile.go", this);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<GoCheck, Tree, Symbol, GoScanContext> detectionStore,
            @Nonnull List<INode> nodes) {
        if (findingId == 0) {
            assertsGenerateKey(detectionStore, nodes);
        } else if (findingId == 1) {
            assertsSignPSS(detectionStore, nodes);
        }
    }

    private void assertsGenerateKey(
            @Nonnull DetectionStore<GoCheck, Tree, Symbol, GoScanContext> detectionStore,
            @Nonnull List<INode> nodes) {
        /*
         * Detection Store
         */
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(KeyContext.class);
        IValue<Tree> value0 = detectionStore.getDetectionValues().get(0);
        assertThat(value0).isInstanceOf(ValueAction.class);
        assertThat(value0.asString()).isEqualTo("RSA");

        DetectionStore<GoCheck, Tree, Symbol, GoScanContext> keySizeStore =
                getStoreOfValueType(KeySize.class, detectionStore.getChildren());
        assertThat(keySizeStore).isNotNull();
        assertThat(keySizeStore.getDetectionValues().get(0).asString()).isEqualTo("2048");

        /*
         * Translation
         */
        assertThat(nodes).hasSize(1);
        INode rsaNode = nodes.get(0);
        assertThat(rsaNode.getKind()).isEqualTo(PublicKeyEncryption.class);
        assertThat(rsaNode.asString()).isEqualTo("RSA-2048");

        INode keyLengthNode = rsaNode.getChildren().get(KeyLength.class);
        assertThat(keyLengthNode).isNotNull();
        assertThat(keyLengthNode.asString()).isEqualTo("2048");
    }

    private void assertsSignPSS(
            @Nonnull DetectionStore<GoCheck, Tree, Symbol, GoScanContext> detectionStore,
            @Nonnull List<INode> nodes) {
        /*
         * Detection Store
         */
        assertThat(detectionStore).isNotNull();
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(SignatureContext.class);
        IValue<Tree> value0 = detectionStore.getDetectionValues().get(0);
        assertThat(value0).isInstanceOf(ValueAction.class);
        assertThat(value0.asString()).isEqualTo("RSA-PSS");

        // Key tracing child (from PrivateKey -> GenerateKey depending detection)
        DetectionStore<GoCheck, Tree, Symbol, GoScanContext> keyStore =
                detectionStore.getChildren().stream()
                        .filter(s -> s.getDetectionValueContext() instanceof KeyContext)
                        .findFirst()
                        .orElse(null);
        assertThat(keyStore).isNotNull();
        assertThat(keyStore.getDetectionValues().get(0).asString()).isEqualTo("RSA");

        /*
         * Translation
         */
        assertThat(nodes).hasSize(1);

        // RSA (Signature)
        INode rsaNode = nodes.get(0);
        assertThat(rsaNode.getKind()).isEqualTo(ProbabilisticSignatureScheme.class);
        assertThat(rsaNode.asString()).isEqualTo("RSA-PSS");

        // Oid
        INode oidNode = rsaNode.getChildren().get(Oid.class);
        assertThat(oidNode).isNotNull();
        assertThat(oidNode.asString()).isEqualTo("1.2.840.113549.1.1.10");
    }
}
