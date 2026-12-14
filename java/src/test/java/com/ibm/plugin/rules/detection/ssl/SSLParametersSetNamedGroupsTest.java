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
package com.ibm.plugin.rules.detection.ssl;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.model.INode;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.plugin.TestBase;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import org.cyclonedx.Version;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.ProtocolProperties;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class SSLParametersSetNamedGroupsTest extends TestBase {

    private final CBOMOutputFile output = new CBOMOutputFile();

    @Test
    void linksTheConfiguredGroupsToTlsAndKeepsTheHybridName() throws Exception {
        CheckVerifier.newVerifier()
                .onFile(
                        "src/test/files/rules/detection/ssl/SSLParametersSetNamedGroupsTestFile.java")
                .withChecks(this)
                .withClassPath(List.of())
                .verifyIssues();

        final Bom bom = output.getBom();
        final Map<String, Component> components =
                bom.getComponents().stream()
                        .collect(Collectors.toMap(Component::getName, Function.identity()));
        assertThat(components).containsOnlyKeys("TLS", "x25519", "ML-KEM-768", "ECDH");
        final Component tls = components.get("TLS");
        final Component x25519 = components.get("x25519");
        final Component kem = components.get("ML-KEM-768");
        final Component ecdh = components.get("ECDH");
        final ProtocolProperties protocol = tls.getCryptoProperties().getProtocolProperties();
        assertThat(protocol.getVersion()).isNull();
        assertThat(protocol.getCipherSuites()).isNull();
        assertThat(protocol.getCryptoRefArray())
                .containsExactlyInAnyOrder(x25519.getBomRef(), kem.getBomRef(), ecdh.getBomRef());
        assertThat(tls.getEvidence().getOccurrences())
                .extracting(Occurrence::getAdditionalContext)
                .containsExactlyInAnyOrder("X25519MLKEM768", "x25519", "secp256r1");
        assertThat(x25519.getEvidence().getOccurrences())
                .extracting(Occurrence::getAdditionalContext)
                .containsExactlyInAnyOrder("X25519MLKEM768", "x25519");
        assertThat(kem.getEvidence().getOccurrences())
                .singleElement()
                .satisfies(occurrence -> {
                    assertThat(occurrence.getAdditionalContext()).isEqualTo("X25519MLKEM768");
                    assertThat(occurrence.getLine()).isEqualTo(13);
                });
        assertThat(kem.getCryptoProperties().getAlgorithmProperties().getParameterSetIdentifier())
                .isEqualTo("768");
        assertThat(ecdh.getCryptoProperties().getAlgorithmProperties().getCurve())
                .isEqualTo("secp256r1");

        final String json = BomGeneratorFactory.createJson(Version.VERSION_16, bom).toJsonString();
        assertThat(json).contains("X25519MLKEM768");
        assertThat(new JsonParser().validate(json, Version.VERSION_16)).isEmpty();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        output.add(nodes);
    }
}
