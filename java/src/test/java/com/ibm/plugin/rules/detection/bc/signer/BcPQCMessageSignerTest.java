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
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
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

class BcPQCMessageSignerTest extends TestBase {

    private final Set<String> seen = new HashSet<>();

    @Test
    void test() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/bc/signer/BcPQCMessageSignerTestFile.java")
                .withChecks(this)
                .withClassPath(BouncyCastleJars.bcprov181Jar)
                .verifyIssues();
        assertThat(seen)
                .containsExactlyInAnyOrder(
                        "SLHDSASigner:sha2_128s",
                        "HashSLHDSASigner:sha2_256f_with_sha512",
                        "HashSLHDSASigner:shake_128s_with_shake128",
                        "HashSLHDSASigner:sha2_128s",
                        "HashSLHDSASigner:shake_256f",
                        "HashSLHDSASigner:",
                        "SLHDSASigner:sha2_128s_with_sha256",
                        "MayoSigner:mayo2",
                        "SnovaSigner:SNOVA_24_5_4_SHAKE_ESK",
                        "SLHDSASigner:");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(SignatureContext.class);
        assertThat(nodes).hasSize(1);
        final INode node = nodes.get(0);
        assertThat(node.getKind()).isEqualTo(Signature.class);

        final String signer = detectionStore.getDetectionValues().get(0).asString();
        final DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> parameter =
                getStoreOfValueType(AlgorithmParameter.class, detectionStore.getChildren());
        final String parameterSet =
                parameter == null ? "" : parameter.getDetectionValues().get(0).asString();

        final String key = signer + ":" + parameterSet;
        assertThat(seen.add(key)).as("finding %s reported once", key).isTrue();
        switch (key) {
            case "SLHDSASigner:sha2_128s" -> {
                assertThat(node.asString()).isEqualTo("SLH-DSA-SHA2-128s");
                assertThat(node).isNotInstanceOf(HashSLHDSA.class);
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
                assertNoPreHash(node);
                assertThat(node.getChildren().get(Oid.class).asString())
                        .isEqualTo("2.16.840.1.101.3.4.3.20");
            }
            case "HashSLHDSASigner:sha2_256f_with_sha512" -> {
                assertThat(node.asString()).isEqualTo("HashSLH-DSA-SHA2-256f-SHA-512");
                assertThat(node).isInstanceOf(HashSLHDSA.class);
                assertThat(node.getChildren().get(Verify.class)).isNotNull();
                assertThat(node.getChildren().get(ParameterSetIdentifier.class).asString())
                        .isEqualTo("SHA2-256f");
                assertThat(node.getChildren().get(MessageDigest.class).asString())
                        .isEqualTo("SHA-512");
                assertThat(node.getChildren().get(Oid.class).asString())
                        .isEqualTo("2.16.840.1.101.3.4.3.40");
            }
            case "HashSLHDSASigner:shake_128s_with_shake128" -> {
                assertThat(node.asString()).isEqualTo("HashSLH-DSA-SHAKE-128s-SHAKE128");
                assertThat(node).isInstanceOf(HashSLHDSA.class);
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
                assertThat(node.getChildren().get(Oid.class).asString())
                        .isEqualTo("2.16.840.1.101.3.4.3.41");
            }
            case "HashSLHDSASigner:sha2_128s" -> {
                // a pure parameter set: Bouncy Castle pre-hashes with SHA-256 for SHA2-128s
                assertThat(node.asString()).isEqualTo("HashSLH-DSA-SHA2-128s-SHA-256");
                assertThat(node).isInstanceOf(HashSLHDSA.class);
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
                assertThat(node.getChildren().get(ParameterSetIdentifier.class).asString())
                        .isEqualTo("SHA2-128s");
                assertThat(node.getChildren().get(MessageDigest.class).asString())
                        .isEqualTo("SHA-256");
                // the code names no digest: it is the one Bouncy Castle uses, so it is enriched
                assertThat(node.getChildren().get(MessageDigest.class).getOrigin())
                        .isEqualTo(NodeOrigin.ENRICHED);
                assertThat(node.getChildren().get(ExtendableOutputFunction.class)).isNull();
                assertThat(node.getChildren().get(Oid.class).asString())
                        .isEqualTo("2.16.840.1.101.3.4.3.35");
            }
            case "HashSLHDSASigner:shake_256f" -> {
                assertThat(node.asString()).isEqualTo("HashSLH-DSA-SHAKE-256f-SHAKE256");
                assertThat(node).isInstanceOf(HashSLHDSA.class);
                assertThat(node.getChildren().get(Verify.class)).isNotNull();
                assertThat(node.getChildren().get(ParameterSetIdentifier.class).asString())
                        .isEqualTo("SHAKE-256f");
                assertThat(node.getChildren().get(ExtendableOutputFunction.class).asString())
                        .isEqualTo("SHAKE256");
                assertThat(node.getChildren().get(ExtendableOutputFunction.class).getOrigin())
                        .isEqualTo(NodeOrigin.ENRICHED);
                assertThat(node.getChildren().get(MessageDigest.class)).isNull();
                assertThat(node.getChildren().get(Oid.class).asString())
                        .isEqualTo("2.16.840.1.101.3.4.3.46");
            }
            case "SLHDSASigner:sha2_128s_with_sha256" -> {
                // a pre-hash key makes even the pure signer report HashSLH-DSA, as written
                assertThat(node.asString()).isEqualTo("HashSLH-DSA-SHA2-128s-SHA-256");
                assertThat(node).isInstanceOf(HashSLHDSA.class);
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
                assertThat(node.getChildren().get(MessageDigest.class).getOrigin())
                        .isEqualTo(NodeOrigin.DETECTED);
                assertThat(node.getChildren().get(Oid.class).asString())
                        .isEqualTo("2.16.840.1.101.3.4.3.35");
            }
            case "HashSLHDSASigner:" -> {
                // pre-hash is certain, but without the parameter set neither digest nor OID is
                assertThat(node.asString()).isEqualTo("HashSLH-DSA");
                assertThat(node).isInstanceOf(HashSLHDSA.class);
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
                assertThat(node.getChildren().get(ParameterSetIdentifier.class)).isNull();
                assertNoPreHash(node);
                assertThat(node.getChildren().get(Oid.class)).isNull();
            }
            case "MayoSigner:mayo2" -> {
                assertThat(node.asString()).isEqualTo("MAYO_2");
                assertThat(node.getChildren().get(Sign.class)).isNotNull();
            }
            case "SnovaSigner:SNOVA_24_5_4_SHAKE_ESK" -> {
                assertThat(node.asString()).isEqualTo("SNOVA_24_5_4_SHAKE_ESK");
                assertThat(node.getChildren().get(Verify.class)).isNotNull();
            }
            case "SLHDSASigner:" -> {
                // the key is not built in the method, so no parameter set can be resolved
                assertThat(node.asString()).isEqualTo("SLH-DSA");
                assertThat(node).isNotInstanceOf(HashSLHDSA.class);
                assertThat(node.getChildren().get(ParameterSetIdentifier.class)).isNull();
                assertNoPreHash(node);
                assertThat(node.getChildren().get(Oid.class)).isNull();
            }
            default ->
                    throw new IllegalStateException(
                            "Unexpected finding " + findingId + ": " + signer + " " + parameterSet);
        }
    }

    private static void assertNoPreHash(@Nonnull INode node) {
        assertThat(node.getChildren().get(MessageDigest.class)).isNull();
        assertThat(node.getChildren().get(ExtendableOutputFunction.class)).isNull();
    }
}
