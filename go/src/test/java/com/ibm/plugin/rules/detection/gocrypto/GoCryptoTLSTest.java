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
import com.ibm.engine.model.CipherSuite;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.Protocol;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.ProtocolContext;
import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.collections.CipherSuiteCollection;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.plugin.TestBase;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.go.symbols.Symbol;
import org.sonar.go.testing.GoVerifier;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.checks.GoCheck;

class GoCryptoTLSTest extends TestBase {
    private record Settings(List<String> versions, List<String> suites) {}

    private final List<Settings> detected = new ArrayList<>();
    private final List<List<String>> callsByConfig = new ArrayList<>();

    @Test
    void reportsEachConfigAtItsLiteral() {
        assertThat(RuleSets.rulesOf(GoCryptoTLS.class)).hasSize(1);
        GoVerifier.verify("rules/detection/gocrypto/GoCryptoTLSCoverage.go", this);
        assertThat(callsByConfig)
                .containsExactly(List.of("Dial"), List.of("Listen"), List.of("Dial"));
    }

    @Test
    void reportsEachLiteralOnceAcrossScopesAndRepeatedCalls() {
        GoVerifier.verify("rules/detection/gocrypto/GoCryptoTLSScopes.go", this);
        assertThat(callsByConfig)
                .containsExactly(
                        List.of("DialWithDialer"),
                        List.of("Listen"),
                        List.of("NewListener"),
                        List.of("Server"),
                        List.of("Client"),
                        List.of("Server", "Client"));
    }

    @Test
    void capturesEachSettingOnceForLiteralAndAssignedConfigs() {
        GoVerifier.verify("rules/detection/gocrypto/GoCryptoTLSTestFile.go", this);
        String rsa = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
        var singleBound =
                new Settings(
                        List.of("VersionTLS12"),
                        List.of(rsa, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"));
        var bothBounds = new Settings(List.of("VersionTLS12", "VersionTLS12"), List.of(rsa));
        assertThat(detected)
                .containsExactly(
                        singleBound,
                        new Settings(List.of("VersionTLS13"), List.of()),
                        bothBounds,
                        bothBounds,
                        bothBounds);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<GoCheck, Tree, Symbol, GoScanContext> detectionStore,
            @Nonnull List<INode> nodes) {
        /*
         * Detection Store
         */
        assertThat(detectionStore).isNotNull();
        assertThat(detectionStore.getLevel()).isZero();
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(ProtocolContext.class);
        IValue<Tree> value0 = detectionStore.getDetectionValues().get(0);
        assertThat(value0).isInstanceOf(ValueAction.class);
        assertThat(value0.asString()).isEqualTo("TLS");

        List<String> versions = new ArrayList<>();
        List<String> suites = new ArrayList<>();
        List<String> calls = new ArrayList<>();
        for (var child : detectionStore.getChildren()) {
            assertThat(child.getDetectionValueContext()).isInstanceOf(ProtocolContext.class);
            if (child.getDetectionRule().receiverIndex().isPresent()) {
                child.getActionValue().ifPresent(action -> calls.add(action.asString()));
                continue;
            }
            assertThat(child.getDetectionValues()).hasSize(1);
            var value = child.getDetectionValues().getFirst();
            if (value instanceof Protocol<?>) {
                versions.add(value.asString());
            } else {
                assertThat(value).isInstanceOf(CipherSuite.class);
                suites.add(value.asString());
            }
        }
        if (!calls.isEmpty()) {
            callsByConfig.add(calls);
        }
        detected.add(new Settings(versions, suites));

        /*
         * Translation
         */
        assertThat(nodes).hasSize(1);

        // TLS
        INode tLSNode = nodes.get(0);
        assertThat(tLSNode.getKind()).isEqualTo(TLS.class);
        String version = versions.getFirst().replace("VersionTLS1", "1.");
        assertThat(tLSNode.getChildren()).hasSize(suites.isEmpty() ? 1 : 2);
        assertThat(tLSNode.asString()).isEqualTo("TLSv" + version);

        // CipherSuiteCollection under TLS
        INode cipherSuiteCollectionNode = tLSNode.getChildren().get(CipherSuiteCollection.class);
        if (suites.isEmpty()) {
            assertThat(cipherSuiteCollectionNode).isNull();
        } else {
            assertThat(cipherSuiteCollectionNode).isNotNull();
            assertThat(cipherSuiteCollectionNode.getChildren()).isEmpty();
            assertThat(cipherSuiteCollectionNode.asString()).isEqualTo(suites.toString());
        }

        // Version under TLS
        INode versionNode = tLSNode.getChildren().get(Version.class);
        assertThat(versionNode).isNotNull();
        assertThat(versionNode.getChildren()).isEmpty();
        assertThat(versionNode.asString()).isEqualTo(version);
    }
}
