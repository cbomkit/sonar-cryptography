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
package com.ibm.plugin.rules.detection.jca.signature;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import com.ibm.plugin.TestBase;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class JcaSlhDsaGetInstanceTest extends TestBase {

    private final List<INode> nodes = new ArrayList<>();

    @Test
    void mapsSlhDsaAndMlDsaNamesAndOidsToSignatures() {
        CheckVerifier.newVerifier()
                .onFile(
                        "src/test/files/rules/detection/jca/signature/JcaSlhDsaGetInstanceTestFile.java")
                .withChecks(this)
                .verifyIssues();

        // Signature.getInstance("SLH-DSA") and KeyPairGenerator.getInstance("SLH-DSA-SHA2-128s")
        final Bom bom =
                new CBOMOutputFileFactory().createOutputFormat(nodes.subList(0, 2)).getBom();
        final Map<String, Primitive> primitives =
                bom.getComponents().stream()
                        .filter(c -> c.getCryptoProperties().getAssetType() == AssetType.ALGORITHM)
                        .collect(
                                Collectors.toMap(
                                        Component::getName,
                                        c ->
                                                c.getCryptoProperties()
                                                        .getAlgorithmProperties()
                                                        .getPrimitive()));
        assertThat(primitives)
                .containsOnly(
                        Map.entry("SLH-DSA", Primitive.SIGNATURE),
                        Map.entry("SLH-DSA-SHA2-128s", Primitive.SIGNATURE));
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        final INode node = nodes.getFirst();
        this.nodes.add(node);
        switch (findingId) {
            case 0 -> {
                // the generic name leaves the parameter set, and so the OID, open
                assertPureSlhDsa(node, "SLH-DSA");
                assertThat(node.hasChildOfType(ParameterSetIdentifier.class)).isEmpty();
                assertThat(node.hasChildOfType(Oid.class)).isEmpty();
            }
            case 1 -> {
                // a key is named after its algorithm's family, as for every other key
                assertThat(node).isExactlyInstanceOf(Key.class);
                assertThat(node.asString()).isEqualTo("SLH-DSA");
                final INode algorithm = node.hasChildOfType(Signature.class).orElseThrow();
                assertPureSlhDsa(algorithm, "SLH-DSA-SHA2-128s");
                assertThat(algorithm.hasChildOfType(KeyGeneration.class)).isPresent();
                assertThat(algorithm.hasChildOfType(Oid.class))
                        .map(INode::asString)
                        .contains("2.16.840.1.101.3.4.3.20");
            }
            case 2 -> {
                // Bouncy Castle's upper-case spelling keeps the FIPS 205 one
                assertPureSlhDsa(node, "SLH-DSA-SHAKE-256f");
                assertThat(node.hasChildOfType(Oid.class))
                        .map(INode::asString)
                        .contains("2.16.840.1.101.3.4.3.31");
            }
            case 3 -> {
                assertPureSlhDsa(node, "SLH-DSA-SHA2-128s");
                assertThat(node.hasChildOfType(Oid.class))
                        .map(INode::asString)
                        .contains("2.16.840.1.101.3.4.3.20");
            }
            case 4 -> {
                assertThat(node).isInstanceOf(HashSLHDSA.class);
                assertThat(node.asString()).isEqualTo("HashSLH-DSA-SHA2-128s-SHA-256");
                assertThat(node.hasChildOfType(MessageDigest.class))
                        .map(INode::asString)
                        .contains("SHA-256");
                assertThat(node.hasChildOfType(Oid.class))
                        .map(INode::asString)
                        .contains("2.16.840.1.101.3.4.3.35");
            }
            case 5 -> {
                assertThat(node).isExactlyInstanceOf(MLDSA.class);
                assertThat(node.asString()).isEqualTo("ML-DSA-65");
                assertThat(node.hasChildOfType(Oid.class))
                        .map(INode::asString)
                        .contains("2.16.840.1.101.3.4.3.18");
            }
            case 6 -> {
                // an unassigned arc is not guessed to be SLH-DSA
                assertThat(node).isNotInstanceOf(SPHINCSPlus.class);
                assertThat(node.is(Unknown.class)).isTrue();
                assertThat(node.hasChildOfType(ParameterSetIdentifier.class)).isEmpty();
            }
            default -> throw new AssertionError("Unexpected finding: " + findingId);
        }
    }

    private static void assertPureSlhDsa(@Nonnull INode node, @Nonnull String name) {
        assertThat(node).isExactlyInstanceOf(SPHINCSPlus.class);
        assertThat(node.is(Signature.class)).isTrue();
        assertThat(node.asString()).isEqualTo(name);
        assertThat(node.hasChildOfType(MessageDigest.class)).isEmpty();
        assertThat(node.hasChildOfType(ExtendableOutputFunction.class)).isEmpty();
    }
}
