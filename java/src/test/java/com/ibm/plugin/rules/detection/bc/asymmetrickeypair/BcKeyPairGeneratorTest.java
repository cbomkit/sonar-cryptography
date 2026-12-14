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
package com.ibm.plugin.rules.detection.bc.asymmetrickeypair;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.AlgorithmParameter;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.plugin.TestBase;
import com.ibm.plugin.rules.detection.bc.BouncyCastleJars;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class BcKeyPairGeneratorTest extends TestBase {

    private final List<String> seen = new ArrayList<>();

    @Test
    void test() {
        CheckVerifier.newVerifier()
                .onFile(
                        "src/test/files/rules/detection/bc/asymmetrickeypair/BcKeyPairGeneratorTestFile.java")
                .withChecks(this)
                .withClassPath(BouncyCastleJars.bcprov181Jar)
                .verifyIssues();
        assertThat(seen)
                .containsExactlyInAnyOrder(
                        "Ed25519",
                        "x25519",
                        "SM2",
                        "EC",
                        "DSA",
                        "ML-DSA-65",
                        "ML-KEM-768",
                        "SLH-DSA-SHAKE-256f",
                        "X-Wing",
                        "ML-DSA",
                        "Cramer-Shoup",
                        "ECCSI",
                        "NewHope",
                        "McEliece",
                        "McEliece");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(KeyContext.class);
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        assertThat(detectionStore.getDetectionValues().get(0)).isInstanceOf(ValueAction.class);
        assertThat(nodes).hasSize(1);
        final INode node = nodes.get(0);
        seen.add(node.asString());
        assertThat(node.getChildren().get(KeyGeneration.class)).isNotNull();

        final String generator = detectionStore.getDetectionValues().get(0).asString();
        switch (generator) {
            case "Ed25519KeyPairGenerator" ->
                    assertNode(node, Signature.class, "Ed25519", null, "1.3.101.112");
            case "X25519KeyPairGenerator" ->
                    assertNode(node, KeyAgreement.class, "x25519", null, "1.3.101.110");
            case "SM2KeyPairGenerator" -> assertNode(node, Signature.class, "SM2", null, null);
            case "ECKeyPairGenerator" -> {
                // the curve is set at init, which this generator does not call
                assertNode(node, PublicKeyEncryption.class, "EC", null, "1.2.840.10045.2.1");
                assertThat(node.getChildren().get(EllipticCurve.class)).isNull();
            }
            case "DSAKeyPairGenerator" ->
                    assertNode(node, Signature.class, "DSA", null, "1.2.840.10040.4.1");
            case "MLDSAKeyPairGenerator" -> {
                final DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> parameter =
                        getStoreOfValueType(AlgorithmParameter.class, detectionStore.getChildren());
                if (parameter != null) {
                    assertParameter(detectionStore, "ml_dsa_65");
                    assertNode(node, Signature.class, "ML-DSA-65", "65", "2.16.840.1.101.3.4.3.18");
                } else {
                    // the parameter set is unresolvable: no guessed parameter set and no OID
                    assertNode(node, Signature.class, "ML-DSA", null, null);
                }
            }
            case "MLKEMKeyPairGenerator" -> {
                assertParameter(detectionStore, "ml_kem_768");
                assertNode(
                        node,
                        KeyEncapsulationMechanism.class,
                        "ML-KEM-768",
                        "768",
                        "2.16.840.1.101.3.4.4.2");
            }
            case "SLHDSAKeyPairGenerator" -> {
                assertParameter(detectionStore, "shake_256f");
                assertNode(
                        node,
                        Signature.class,
                        "SLH-DSA-SHAKE-256f",
                        "SHAKE-256f",
                        "2.16.840.1.101.3.4.3.31");
            }
            case "XWingKeyPairGenerator" ->
                    assertNode(
                            node,
                            KeyEncapsulationMechanism.class,
                            "X-Wing",
                            null,
                            "1.3.6.1.4.1.62253.25722");
            case "CramerShoupKeyPairGenerator" ->
                    assertNode(node, PublicKeyEncryption.class, "Cramer-Shoup", null, null);
            case "ECCSIKeyPairGenerator" -> assertNode(node, Signature.class, "ECCSI", null, null);
            case "NHKeyPairGenerator" ->
                    assertNode(node, KeyAgreement.class, "NewHope", null, null);
            case "McElieceKeyPairGenerator", "McElieceCCA2KeyPairGenerator" ->
                    assertNode(node, PublicKeyEncryption.class, "McEliece", null, null);
            default -> throw new IllegalStateException("Unexpected finding: " + generator);
        }
    }

    private void assertParameter(
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull String expected) {
        final DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> store =
                getStoreOfValueType(AlgorithmParameter.class, detectionStore.getChildren());
        assertThat(store).isNotNull();
        assertThat(store.getDetectionValues()).hasSize(1);
        assertThat(store.getDetectionValues().get(0).asString()).isEqualTo(expected);
    }

    private static void assertNode(
            @Nonnull INode node,
            @Nonnull Class<? extends INode> kind,
            @Nonnull String name,
            @Nullable String parameterSet,
            @Nullable String oid) {
        assertThat(node.getKind()).isEqualTo(kind);
        assertThat(node.asString()).isEqualTo(name);
        final INode parameterSetNode = node.getChildren().get(ParameterSetIdentifier.class);
        if (parameterSet == null) {
            assertThat(parameterSetNode).isNull();
        } else {
            assertThat(parameterSetNode).isNotNull();
            assertThat(parameterSetNode.asString()).isEqualTo(parameterSet);
        }
        final INode oidNode = node.getChildren().get(Oid.class);
        if (oid == null) {
            assertThat(oidNode).isNull();
        } else {
            assertThat(oidNode).isNotNull();
            assertThat(oidNode.asString()).isEqualTo(oid);
        }
    }
}
