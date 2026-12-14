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
package com.ibm.plugin.rules.detection.bc.signer;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.AlgorithmParameter;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.OperationMode;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.DigestSize;
import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.HashMLDSA;
import com.ibm.mapper.model.functionality.Digest;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.plugin.TestBase;
import com.ibm.plugin.rules.detection.bc.BouncyCastleJars;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * {@code HashMLDSASigner} always pre-hashes. With a pure parameter set Bouncy Castle picks SHA-512
 * itself, in every release the tests pin except 1.81, which used SHAKE256 and is not modelled.
 */
class BcHashMLDSASignerTest extends TestBase {

    private final Set<String> seen = new HashSet<>();

    @Test
    void test() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/bc/signer/BcHashMLDSASignerTestFile.java")
                .withChecks(this)
                .withClassPath(BouncyCastleJars.latestJar)
                .verifyIssues();
        assertThat(seen)
                .containsExactlyInAnyOrder(
                        "HashMLDSASigner:ml_dsa_44_with_sha512",
                        "HashMLDSASigner:ml_dsa_65",
                        "HashMLDSASigner:ml_dsa_87",
                        "HashMLDSASigner:",
                        "MLDSASigner:ml_dsa_44_with_sha512");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(SignatureContext.class);
        final IValue<Tree> value0 = detectionStore.getDetectionValues().get(0);
        assertThat(value0).isInstanceOf(ValueAction.class);
        assertThat(nodes).hasSize(1);
        final INode node = nodes.get(0);
        assertThat(node.getKind()).isEqualTo(Signature.class);

        final DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> parameter =
                getStoreOfValueType(AlgorithmParameter.class, detectionStore.getChildren());
        final String parameterSet =
                parameter == null ? "" : parameter.getDetectionValues().get(0).asString();
        final String key = value0.asString() + ":" + parameterSet;
        assertThat(seen.add(key)).as("finding %s reported once", key).isTrue();

        switch (key) {
            case "HashMLDSASigner:ml_dsa_44_with_sha512" ->
                    assertPreHashConstant(detectionStore, node);
            case "HashMLDSASigner:ml_dsa_65" -> {
                // a pure parameter set: Bouncy Castle pre-hashes with SHA-512
                assertEnrichedSha512(node, "HashML-DSA-65-SHA-512", "65");
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
                assertThat(node.getChildren().get(Oid.class).asString())
                        .isEqualTo("2.16.840.1.101.3.4.3.33");
            }
            case "HashMLDSASigner:ml_dsa_87" -> {
                assertEnrichedSha512(node, "HashML-DSA-87-SHA-512", "87");
                assertThat(node.getChildren().get(Verify.class)).isNotNull();
                assertThat(node.getChildren().get(Oid.class).asString())
                        .isEqualTo("2.16.840.1.101.3.4.3.34");
            }
            case "HashMLDSASigner:" -> {
                // pre-hash is certain, but without the parameter set neither digest nor OID is
                assertThat(node).isInstanceOf(HashMLDSA.class);
                assertThat(node.asString()).isEqualTo("HashML-DSA");
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
                assertThat(node.getChildren().get(ParameterSetIdentifier.class)).isNull();
                assertThat(node.getChildren().get(MessageDigest.class)).isNull();
                assertThat(node.getChildren().get(ExtendableOutputFunction.class)).isNull();
                assertThat(node.getChildren().get(Oid.class)).isNull();
            }
            case "MLDSASigner:ml_dsa_44_with_sha512" -> {
                // a pre-hash key makes even the pure signer report HashML-DSA, as written
                assertThat(node).isInstanceOf(HashMLDSA.class);
                assertThat(node.asString()).isEqualTo("HashML-DSA-44-SHA-512");
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
                assertThat(node.getChildren().get(Oid.class).asString())
                        .isEqualTo("2.16.840.1.101.3.4.3.32");
            }
            default ->
                    throw new IllegalStateException("Unexpected finding " + findingId + ": " + key);
        }
    }

    private void assertPreHashConstant(
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull INode signatureNode) {
        /*
         * Detection Store
         */
        DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> store_1 =
                getStoreOfValueType(OperationMode.class, detectionStore.getChildren());
        assertThat(store_1.getDetectionValues()).hasSize(1);
        assertThat(store_1.getDetectionValueContext()).isInstanceOf(SignatureContext.class);
        IValue<Tree> value0_1 = store_1.getDetectionValues().get(0);
        assertThat(value0_1).isInstanceOf(OperationMode.class);
        assertThat(value0_1.asString()).isEqualTo("1");

        DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> store_1_1 =
                getStoreOfValueType(AlgorithmParameter.class, store_1.getChildren());
        assertThat(store_1_1.getDetectionValues()).hasSize(1);
        assertThat(store_1_1.getDetectionValueContext()).isInstanceOf(SignatureContext.class);
        IValue<Tree> value0_1_1 = store_1_1.getDetectionValues().get(0);
        assertThat(value0_1_1).isInstanceOf(AlgorithmParameter.class);
        assertThat(value0_1_1.asString()).isEqualTo("ml_dsa_44_with_sha512");

        /*
         * Translation
         */

        // Signature
        assertThat(signatureNode).isInstanceOf(HashMLDSA.class);
        assertThat(signatureNode.getChildren()).hasSize(4);
        assertThat(signatureNode.asString()).isEqualTo("HashML-DSA-44-SHA-512");

        // Oid under Signature
        INode oidNode = signatureNode.getChildren().get(Oid.class);
        assertThat(oidNode).isNotNull();
        assertThat(oidNode.getChildren()).isEmpty();
        assertThat(oidNode.asString()).isEqualTo("2.16.840.1.101.3.4.3.32");

        // Sign under Signature
        INode signNode = signatureNode.getChildren().get(Sign.class);
        assertThat(signNode).isNotNull();
        assertThat(signNode.getChildren()).isEmpty();
        assertThat(signNode.asString()).isEqualTo("SIGN");

        // ParameterSetIdentifier under Signature
        INode parameterSetIdentifierNode =
                signatureNode.getChildren().get(ParameterSetIdentifier.class);
        assertThat(parameterSetIdentifierNode).isNotNull();
        assertThat(parameterSetIdentifierNode.getChildren()).isEmpty();
        assertThat(parameterSetIdentifierNode.asString()).isEqualTo("44");

        // MessageDigest under Signature, named by the key and so detected
        INode messageDigestNode = signatureNode.getChildren().get(MessageDigest.class);
        assertThat(messageDigestNode).isNotNull();
        assertThat(messageDigestNode.getChildren()).hasSize(4);
        assertThat(messageDigestNode.asString()).isEqualTo("SHA-512");
        assertThat(messageDigestNode.getOrigin()).isEqualTo(NodeOrigin.DETECTED);

        // DigestSize under MessageDigest under Signature
        INode digestSizeNode = messageDigestNode.getChildren().get(DigestSize.class);
        assertThat(digestSizeNode).isNotNull();
        assertThat(digestSizeNode.getChildren()).isEmpty();
        assertThat(digestSizeNode.asString()).isEqualTo("512");

        // BlockSize under MessageDigest under Signature
        INode blockSizeNode = messageDigestNode.getChildren().get(BlockSize.class);
        assertThat(blockSizeNode).isNotNull();
        assertThat(blockSizeNode.getChildren()).isEmpty();
        assertThat(blockSizeNode.asString()).isEqualTo("1024");

        // Oid under MessageDigest under Signature
        INode oidNode1 = messageDigestNode.getChildren().get(Oid.class);
        assertThat(oidNode1).isNotNull();
        assertThat(oidNode1.getChildren()).isEmpty();
        assertThat(oidNode1.asString()).isEqualTo("2.16.840.1.101.3.4.2.3");

        // Digest under MessageDigest under Signature
        INode digestNode = messageDigestNode.getChildren().get(Digest.class);
        assertThat(digestNode).isNotNull();
        assertThat(digestNode.getChildren()).isEmpty();
        assertThat(digestNode.asString()).isEqualTo("DIGEST");
    }

    private static void assertEnrichedSha512(
            @Nonnull INode node, @Nonnull String name, @Nonnull String parameterSet) {
        assertThat(node).isInstanceOf(HashMLDSA.class);
        assertThat(node.asString()).isEqualTo(name);
        assertThat(node.getChildren().get(ParameterSetIdentifier.class).asString())
                .isEqualTo(parameterSet);
        final INode digest = node.getChildren().get(MessageDigest.class);
        assertThat(digest.asString()).isEqualTo("SHA-512");
        // the code names no digest: it is the one Bouncy Castle uses, so it is enriched
        assertThat(digest.getOrigin()).isEqualTo(NodeOrigin.ENRICHED);
        assertThat(digest.getChildren().get(DigestSize.class).getOrigin())
                .isEqualTo(NodeOrigin.ENRICHED);
        assertThat(node.getChildren().get(ExtendableOutputFunction.class)).isNull();
    }
}
