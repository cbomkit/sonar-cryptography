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
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.model.INode;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.plugin.TestBase;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.RelatedCryptoMaterialType;
import org.junit.jupiter.api.Test;
import org.sonar.go.symbols.Symbol;
import org.sonar.go.testing.GoVerifier;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.checks.GoCheck;

class GoCryptoX509Test extends TestBase {

    private final List<INode> detected = new ArrayList<>();

    public GoCryptoX509Test() {
        super(RuleSets.rulesOf(GoCryptoX509.class));
    }

    @Test
    void reportsCertificatesAndKeysInTheCbom() {
        GoVerifier.verify("rules/detection/gocrypto/GoCryptoX509TestFile.go", this);

        final CBOMOutputFile output = new CBOMOutputFile();
        output.add(detected);
        final List<Component> components = output.getBom().getComponents();
        final Map<String, Component> byRef =
                components.stream()
                        .collect(Collectors.toMap(Component::getBomRef, Function.identity()));

        // Two parse calls and four CreateCertificate calls; certificate requests are skipped.
        final List<Component> certificates =
                components.stream()
                        .filter(c ->
                                c.getCryptoProperties().getAssetType() == AssetType.CERTIFICATE)
                        .toList();
        assertThat(certificates).hasSize(6);
        assertThat(certificates)
                .allSatisfy(certificate -> {
                    var properties = certificate.getCryptoProperties().getCertificateProperties();
                    assertThat(properties.getCertificateFormat()).isEqualTo("X.509");
                    assertThat(properties.getSubjectName()).isNull();
                    assertThat(properties.getIssuerName()).isNull();
                    assertThat(properties.getNotValidBefore()).isNull();
                    assertThat(properties.getNotValidAfter()).isNull();
                    assertThat(properties.getSignatureAlgorithmRef()).isNull();
                });

        // Only a key generated in the same function identifies the subject key.
        final List<String> subjectAlgorithms =
                certificates.stream()
                        .map(c ->
                                c.getCryptoProperties()
                                        .getCertificateProperties()
                                        .getSubjectPublicKeyRef())
                        .filter(ref -> ref != null)
                        .map(ref -> {
                            var material =
                                    byRef.get(ref)
                                            .getCryptoProperties()
                                            .getRelatedCryptoMaterialProperties();
                            assertThat(material.getType())
                                    .isEqualTo(RelatedCryptoMaterialType.PUBLIC_KEY);
                            return byRef.get(material.getAlgorithmRef()).getName();
                        })
                        .toList();
        assertThat(subjectAlgorithms)
                .containsExactlyInAnyOrder("RSA-2048", "ECDSA-secp256r1", "Ed25519");

        final List<RelatedCryptoMaterialType> keyTypes =
                components.stream()
                        .map(c -> c.getCryptoProperties().getRelatedCryptoMaterialProperties())
                        .filter(material -> material != null)
                        .map(material -> material.getType())
                        .toList();
        // Eleven Parse and Marshal calls, plus the three subject keys above.
        assertThat(keyTypes)
                .filteredOn(type -> type == RelatedCryptoMaterialType.PUBLIC_KEY)
                .hasSize(7);
        assertThat(keyTypes)
                .filteredOn(type -> type == RelatedCryptoMaterialType.PRIVATE_KEY)
                .hasSize(7);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<GoCheck, Tree, Symbol, GoScanContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(KeyContext.class);
        assertThat(nodes).hasSize(1);
        detected.addAll(nodes);
    }
}
