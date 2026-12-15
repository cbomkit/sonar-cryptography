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
package com.ibm.plugin.rules.detection.bc.signer;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.AlgorithmParameter;
import com.ibm.engine.model.context.PRNGContext;
import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.HashMLDSA;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.plugin.TestBase;
import com.ibm.plugin.rules.detection.bc.BouncyCastleJars;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Bouncy Castle 1.84 to 1.86 copied post-quantum classes from {@code pqc.crypto} into {@code
 * crypto.generators}, {@code crypto.signers}, {@code crypto.kems} and {@code crypto.params}. Each
 * copy is detected, and maps to the same algorithm as the class it copies. The copies must still be
 * detected in 1.87, which removed the LMS, HSS, XMSS and XMSS^MT originals from {@code pqc.crypto}.
 */
class BcRelocatedPQCTest extends TestBase {

    private final List<String> seen = new ArrayList<>();

    @ParameterizedTest(name = "bcprov {0}")
    @ValueSource(strings = {"1.86", "1.87"})
    void test(@Nonnull String release) {
        seen.clear();
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/bc/signer/BcRelocatedPQCTestFile.java")
                .withChecks(this)
                .withClassPath(BouncyCastleJars.release(release))
                .verifyIssues();
        assertThat(seen)
                .containsExactlyInAnyOrder(
                        "MLDSAKeyPairGenerator",
                        "CMCEKeyPairGenerator",
                        "LMSKeyPairGenerator",
                        "XMSSKeyPairGenerator",
                        "SLHDSASigner",
                        "MLDSASigner",
                        "HashMLDSASigner",
                        "HashSLHDSASigner:sha2_128s",
                        "HashMLDSASigner:ml_dsa_65",
                        "LMSSigner",
                        "HSSSigner",
                        "XMSSSigner",
                        "XMSSMTSigner",
                        "MLKEMGenerator",
                        "MLKEMExtractor",
                        "FrodoKEMGenerator",
                        "CMCEKEMExtractor");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        if (detectionStore.getDetectionValueContext() instanceof PRNGContext) {
            return;
        }
        assertThat(nodes).hasSize(1);
        final INode node = nodes.get(0);
        final String signer = detectionStore.getDetectionValues().get(0).asString();
        final DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> parameter =
                getStoreOfValueType(AlgorithmParameter.class, detectionStore.getChildren());
        // the pre-hash signers are keyed by their parameter set too, to tell their cases apart
        final String detected =
                parameter != null && signer.startsWith("Hash")
                        ? signer + ":" + parameter.getDetectionValues().get(0).asString()
                        : signer;
        seen.add(detected);

        switch (detected) {
            case "MLDSAKeyPairGenerator" -> {
                assertNode(node, Signature.class, "ML-DSA-44", "2.16.840.1.101.3.4.3.17");
                assertThat(node.getChildren().get(KeyGeneration.class)).isNotNull();
            }
            case "CMCEKeyPairGenerator" ->
                    assertNode(node, KeyEncapsulationMechanism.class, "Classic McEliece", null);
            case "LMSKeyPairGenerator" -> assertNode(node, Signature.class, "LMS", null);
            case "XMSSKeyPairGenerator" -> assertNode(node, Signature.class, "XMSS", null);
            case "SLHDSASigner" -> {
                assertNode(node, Signature.class, "SLH-DSA-SHA2-192f", "2.16.840.1.101.3.4.3.23");
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
            }
            case "MLDSASigner" -> {
                assertNode(node, Signature.class, "ML-DSA-87", "2.16.840.1.101.3.4.3.19");
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
            }
            case "HashMLDSASigner" -> {
                // never initialised here: pre-hash is certain, but no parameter set, digest or OID
                assertNode(node, Signature.class, "HashML-DSA", null);
                assertThat(node).isInstanceOf(HashMLDSA.class);
                assertThat(node.getChildren().get(ParameterSetIdentifier.class)).isNull();
                assertThat(node.getChildren().get(MessageDigest.class)).isNull();
            }
            case "HashSLHDSASigner:sha2_128s" -> {
                // a pure set: the enricher adds the digest FIPS 205 pairs with it
                assertNode(
                        node,
                        Signature.class,
                        "HashSLH-DSA-SHA2-128s-SHA-256",
                        "2.16.840.1.101.3.4.3.35");
                assertThat(node).isInstanceOf(HashSLHDSA.class);
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
                assertThat(node.getChildren().get(ParameterSetIdentifier.class).asString())
                        .isEqualTo("SHA2-128s");
                assertThat(node.getChildren().get(MessageDigest.class).getOrigin())
                        .isEqualTo(NodeOrigin.ENRICHED);
                assertThat(node.getChildren().get(ExtendableOutputFunction.class)).isNull();
            }
            case "HashMLDSASigner:ml_dsa_65" -> {
                // a pure set: the enricher adds SHA-512, which Bouncy Castle then uses
                assertNode(
                        node, Signature.class, "HashML-DSA-65-SHA-512", "2.16.840.1.101.3.4.3.33");
                assertThat(node).isInstanceOf(HashMLDSA.class);
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
                assertThat(node.getChildren().get(ParameterSetIdentifier.class).asString())
                        .isEqualTo("65");
                assertThat(node.getChildren().get(MessageDigest.class).getOrigin())
                        .isEqualTo(NodeOrigin.ENRICHED);
                assertThat(node.getChildren().get(ExtendableOutputFunction.class)).isNull();
            }
            case "LMSSigner" -> assertNode(node, Signature.class, "LMS", null);
            case "HSSSigner" -> assertNode(node, Signature.class, "HSS", null);
            case "XMSSSigner" -> assertNode(node, Signature.class, "XMSS", null);
            case "XMSSMTSigner" -> assertNode(node, Signature.class, "XMSSMT", null);
            case "MLKEMGenerator" -> {
                assertNode(
                        node,
                        KeyEncapsulationMechanism.class,
                        "ML-KEM-768",
                        "2.16.840.1.101.3.4.4.2");
                assertThat(node.getChildren().get(Encapsulate.class)).isNotNull();
            }
            case "MLKEMExtractor" -> {
                assertNode(
                        node,
                        KeyEncapsulationMechanism.class,
                        "ML-KEM-512",
                        "2.16.840.1.101.3.4.4.1");
                assertThat(node.getChildren().get(Decapsulate.class)).isNotNull();
            }
            case "FrodoKEMGenerator" -> {
                assertNode(node, KeyEncapsulationMechanism.class, "FrodoKEM", null);
                assertThat(node.getChildren().get(Encapsulate.class)).isNotNull();
            }
            case "CMCEKEMExtractor" -> {
                assertNode(node, KeyEncapsulationMechanism.class, "Classic McEliece", null);
                assertThat(node.getChildren().get(Decapsulate.class)).isNotNull();
            }
            default -> throw new IllegalStateException("Unexpected finding: " + detected);
        }
    }

    private static void assertNode(
            @Nonnull INode node,
            @Nonnull Class<? extends INode> kind,
            @Nonnull String name,
            @Nullable String oid) {
        assertThat(node.getKind()).isEqualTo(kind);
        assertThat(node.asString()).isEqualTo(name);
        if (oid != null) {
            assertThat(node.getChildren().get(Oid.class)).isNotNull();
            assertThat(node.getChildren().get(Oid.class).asString()).isEqualTo(oid);
        }
    }
}
