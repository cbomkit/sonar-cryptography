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
import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.algorithms.HashMLDSA;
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

    private static final List<String> VALUES =
            List.of(
                    "SLH-DSA",
                    "SLH-DSA-SHA2-128s",
                    "SLH-DSA-SHAKE-256F",
                    "2.16.840.1.101.3.4.3.20",
                    "SLH-DSA-SHA2-128S-WITH-SHA256",
                    "OID.2.16.840.1.101.3.4.3.18",
                    "2.16.840.1.101.3.4.3.99",
                    "SLH-DSA-SHAKE-192F-WITH-SHAKE256",
                    "SLH-DSA-SHA2-128S-WITH-SHA512",
                    "HASH-SLH-DSA",
                    "2.16.840.1.101.3.4.3.32");

    private final List<INode> nodes = new ArrayList<>();

    @Test
    void mapsPostQuantumNamesAndOidsToSignatures() {
        CheckVerifier.newVerifier()
                .onFile(
                        "src/test/files/rules/detection/jca/signature/JcaSlhDsaGetInstanceTestFile.java")
                .withChecks(this)
                .verifyIssues();
        assertThat(nodes).hasSize(VALUES.size());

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
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        final IValue<Tree> value = detectionStore.getDetectionValues().getFirst();
        assertThat(value).isInstanceOf(Algorithm.class);
        assertThat(value.asString()).isEqualTo(VALUES.get(findingId));
        assertThat(detectionStore.getDetectionValueContext())
                .isExactlyInstanceOf(findingId == 1 ? KeyContext.class : SignatureContext.class);

        assertThat(nodes).hasSize(1);
        final INode node = nodes.getFirst();
        this.nodes.add(node);
        switch (findingId) {
            case 0 -> {
                // the generic name leaves the parameter set, and so the OID, open
                assertThat(node).isExactlyInstanceOf(SPHINCSPlus.class);
                assertThat(node.asString()).isEqualTo("SLH-DSA");
                assertThat(node.getChildren()).isEmpty();
            }
            case 1 -> {
                // a key is named after its algorithm's family, as for every other key
                assertThat(node).isExactlyInstanceOf(Key.class);
                assertThat(node.asString()).isEqualTo("SLH-DSA");
                assertThat(node.getChildren().keySet()).containsExactly(Signature.class);
                final INode algorithm = node.getChildren().get(Signature.class);
                assertThat(algorithm).isExactlyInstanceOf(SPHINCSPlus.class);
                assertThat(algorithm.asString()).isEqualTo("SLH-DSA-SHA2-128s");
                assertThat(algorithm.getChildren().keySet())
                        .containsExactlyInAnyOrder(
                                ParameterSetIdentifier.class, KeyGeneration.class, Oid.class);
                assertOid(algorithm, "2.16.840.1.101.3.4.3.20");
            }
            case 2 -> {
                // Bouncy Castle's upper-case spelling keeps the FIPS 205 one
                assertPure(node, SPHINCSPlus.class, "SLH-DSA-SHAKE-256f", "SHAKE-256f");
                assertOid(node, "2.16.840.1.101.3.4.3.31");
            }
            case 3 -> {
                assertPure(node, SPHINCSPlus.class, "SLH-DSA-SHA2-128s", "SHA2-128s");
                assertOid(node, "2.16.840.1.101.3.4.3.20");
            }
            case 4 -> {
                assertPreHash(
                        node,
                        HashSLHDSA.class,
                        "HashSLH-DSA-SHA2-128s-SHA-256",
                        "SHA2-128s",
                        MessageDigest.class,
                        "SHA-256");
                assertOid(node, "2.16.840.1.101.3.4.3.35");
            }
            case 5 -> {
                assertPure(node, MLDSA.class, "ML-DSA-65", "65");
                assertOid(node, "2.16.840.1.101.3.4.3.18");
            }
            case 6, 8 -> {
                // an unassigned arc and a digest that is not the set's pair are not guessed
                assertThat(node).isNotInstanceOf(SPHINCSPlus.class).isNotInstanceOf(MLDSA.class);
                assertThat(node.is(Unknown.class)).isTrue();
                assertThat(node.getChildren().keySet()).containsExactly(Unknown.class);
            }
            case 7 -> {
                // the SHAKE pre-hashes are extendable-output functions
                assertPreHash(
                        node,
                        HashSLHDSA.class,
                        "HashSLH-DSA-SHAKE-192f-SHAKE256",
                        "SHAKE-192f",
                        ExtendableOutputFunction.class,
                        "SHAKE256");
                assertOid(node, "2.16.840.1.101.3.4.3.44");
            }
            case 9 -> {
                // the key decides the parameter set and so the digest, which is not guessed
                assertThat(node).isExactlyInstanceOf(HashSLHDSA.class);
                assertThat(node.asString()).isEqualTo("HashSLH-DSA");
                assertThat(node.getChildren()).isEmpty();
            }
            case 10 -> {
                assertPreHash(
                        node,
                        HashMLDSA.class,
                        "HashML-DSA-44-SHA-512",
                        "44",
                        MessageDigest.class,
                        "SHA-512");
                assertOid(node, "2.16.840.1.101.3.4.3.32");
            }
            default -> throw new AssertionError("Unexpected finding: " + findingId);
        }
    }

    private static void assertPure(
            @Nonnull INode node,
            @Nonnull Class<? extends INode> type,
            @Nonnull String name,
            @Nonnull String parameterSet) {
        assertThat(node).isExactlyInstanceOf(type);
        assertThat(node.is(Signature.class)).isTrue();
        assertThat(node.asString()).isEqualTo(name);
        // no digest and no extendable-output function
        assertThat(node.getChildren().keySet())
                .containsExactlyInAnyOrder(ParameterSetIdentifier.class, Oid.class);
        assertThat(node.getChildren().get(ParameterSetIdentifier.class).asString())
                .isEqualTo(parameterSet);
    }

    private static void assertPreHash(
            @Nonnull INode node,
            @Nonnull Class<? extends INode> type,
            @Nonnull String name,
            @Nonnull String parameterSet,
            @Nonnull Class<? extends INode> digestKind,
            @Nonnull String digest) {
        assertThat(node).isExactlyInstanceOf(type);
        assertThat(node.is(Signature.class)).isTrue();
        assertThat(node.asString()).isEqualTo(name);
        assertThat(node.getChildren().keySet())
                .containsExactlyInAnyOrder(ParameterSetIdentifier.class, digestKind, Oid.class);
        assertThat(node.getChildren().get(ParameterSetIdentifier.class).asString())
                .isEqualTo(parameterSet);
        final INode preHash = node.getChildren().get(digestKind);
        assertThat(preHash.asString()).isEqualTo(digest);
        // the algorithm names its digest, so it is detected rather than enriched
        assertThat(preHash.getOrigin()).isEqualTo(NodeOrigin.DETECTED);
    }

    private static void assertOid(@Nonnull INode node, @Nonnull String oid) {
        assertThat(node.getChildren().get(Oid.class).asString()).isEqualTo(oid);
    }
}
