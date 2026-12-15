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
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.plugin.TestBase;
import com.ibm.plugin.rules.detection.bc.BouncyCastleJars;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * {@code DigestingMessageSigner} hashes the message and signs the digest with the wrapped signer.
 * Around SLH-DSA that is pure SLH-DSA, without the FIPS 205 pre-hash domain separator, so it is
 * neither named nor identified as HashSLH-DSA. The digest stays a child of the signature.
 */
class BcDigestingSLHDSASignerTest extends TestBase {

    private final List<String> seen = new ArrayList<>();

    @Test
    void test() {
        CheckVerifier.newVerifier()
                .onFile(
                        "src/test/files/rules/detection/bc/signer/BcDigestingSLHDSASignerTestFile.java")
                .withChecks(this)
                .withClassPath(BouncyCastleJars.bcprov181Jar)
                .verifyIssues();
        assertThat(seen)
                .containsExactlyInAnyOrder(
                        "DigestingMessageSigner:sha2_128s",
                        "SLHDSASigner:",
                        "SHA256Digest:",
                        "DigestingMessageSigner:",
                        "SPHINCSPlusSigner:",
                        "SHA256Digest:");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        final INode node = nodes.get(0);
        final String detected = detectionStore.getDetectionValues().get(0).asString();
        final DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> parameter =
                getStoreOfValueType(AlgorithmParameter.class, detectionStore.getChildren());
        final String parameterSet =
                parameter == null ? "" : parameter.getDetectionValues().get(0).asString();
        seen.add(detected + ":" + parameterSet);

        switch (detected) {
            case "DigestingMessageSigner" -> {
                assertThat(detectionStore.getDetectionValueContext())
                        .isInstanceOf(SignatureContext.class);
                assertThat(node.getKind()).isEqualTo(Signature.class);
                assertThat(node).isNotInstanceOf(HashSLHDSA.class);
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
                // the message digest is kept, but makes the signature neither HashSLH-DSA nor
                // changes its OID
                assertThat(node.getChildren().get(MessageDigest.class).asString())
                        .isEqualTo("SHA-256");
                assertThat(node.getChildren().get(ExtendableOutputFunction.class)).isNull();
                if (parameterSet.equals("sha2_128s")) {
                    assertThat(node.asString()).isEqualTo("SLH-DSA-SHA2-128s");
                    assertThat(node.getChildren().get(ParameterSetIdentifier.class).asString())
                            .isEqualTo("SHA2-128s");
                    assertThat(node.getChildren().get(Oid.class).asString())
                            .isEqualTo("2.16.840.1.101.3.4.3.20");
                } else {
                    // SPHINCSPlusSigner, with a key that is not built here
                    assertThat(node.asString()).isEqualTo("SLH-DSA");
                    assertThat(node.getChildren().get(ParameterSetIdentifier.class)).isNull();
                    assertThat(node.getChildren().get(Oid.class)).isNull();
                }
            }
            case "SLHDSASigner", "SPHINCSPlusSigner" -> {
                // the inner signer, reported on its own; it is not initialised itself
                assertThat(node.asString()).isEqualTo("SLH-DSA");
                assertThat(node).isNotInstanceOf(HashSLHDSA.class);
                assertThat(node.getChildren().get(Sign.class)).isNull();
                assertThat(node.getChildren().get(Oid.class)).isNull();
            }
            case "SHA256Digest" -> {
                assertThat(detectionStore.getDetectionValueContext())
                        .isInstanceOf(DigestContext.class);
                assertThat(node.asString()).isEqualTo("SHA-256");
            }
            default -> throw new IllegalStateException("Unexpected finding: " + detected);
        }
    }
}
