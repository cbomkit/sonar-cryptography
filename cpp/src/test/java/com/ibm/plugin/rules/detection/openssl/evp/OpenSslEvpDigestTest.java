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
package com.ibm.plugin.rules.detection.openssl.evp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.fail;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.DigestSize;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.functionality.Digest;
import com.ibm.plugin.CxxVerifier;
import com.ibm.plugin.TestBase;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import java.util.List;
import java.util.stream.IntStream;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

class OpenSslEvpDigestTest extends TestBase {

    @Test
    void test() {
        CxxVerifier.verify("rules/detection/openssl/evp/OpenSslEvpDigestTestFile.c", this);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull
                    DetectionStore<
                                    SquidCheck<Grammar>,
                                    AstNode,
                                    Symbol,
                                    SquidAstVisitorContext<Grammar>>
                            detectionStore,
            @Nonnull List<INode> nodes) {
        switch (findingId) {
            // EVP_MD_fetch(NULL, "SHA2-256", NULL)
            case 0 -> {
                assertDetected(detectionStore, "SHA2-256");
                assertThat(nodes).hasSize(1);
                assertDigest(nodes.get(0), "SHA-256", 256, 512, "2.16.840.1.101.3.4.2.1");
            }
            // name = "SHA3-512"
            case 1 -> {
                assertDetected(detectionStore, "SHA3-512");
                assertThat(nodes).hasSize(1);
                assertDigest(nodes.get(0), "SHA3-512", 512, 576, "2.16.840.1.101.3.4.2.10");
            }
            // unknown_name_t *name = "SHA2-384", read by sonar-cxx as an assignment
            case 2 -> {
                assertDetected(detectionStore, "SHA2-384");
                assertThat(nodes).hasSize(1);
                assertDigest(nodes.get(0), "SHA-384", 384, 1024, "2.16.840.1.101.3.4.2.2");
            }
            // name = "SHA2-512", or "SHA1" when reassigned
            case 3 -> {
                assertDetected(detectionStore, "SHA2-512", "SHA1");
                assertThat(nodes).hasSize(2);
                assertDigest(nodes.get(0), "SHA-512", 512, 1024, "2.16.840.1.101.3.4.2.3");
                assertDigest(nodes.get(1), "SHA-1", 160, 512, "1.3.14.3.2.26");
            }
            // "NOT-A-DIGEST" is captured, but is no digest the mapper knows
            case 4 -> {
                assertDetected(detectionStore, "NOT-A-DIGEST");
                assertThat(nodes).isEmpty();
            }
            // A macro from an unread header, a parameter, a returned value, a variable that may
            // have been changed, and calls of other functions have no finding.
            default -> fail("Unexpected finding " + findingId);
        }
    }

    private static void assertDetected(
            @Nonnull
                    DetectionStore<
                                    SquidCheck<Grammar>,
                                    AstNode,
                                    Symbol,
                                    SquidAstVisitorContext<Grammar>>
                            detectionStore,
            @Nonnull String... names) {
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(DigestContext.class);
        assertThat(detectionStore.getActionValue()).isEmpty();
        assertThat(detectionStore.getChildren()).isEmpty();

        final List<IValue<AstNode>> values = detectionStore.getDetectionValues();
        assertThat(values).hasSize(names.length);
        IntStream.range(0, names.length)
                .forEach(i -> {
                    assertThat(values.get(i)).isInstanceOf(Algorithm.class);
                    assertThat(values.get(i).asString()).isEqualTo(names[i]);
                });
    }

    private static void assertDigest(
            @Nonnull INode messageDigestNode,
            @Nonnull String digestName,
            int digestSize,
            int blockSize,
            @Nonnull String oid) {
        // MessageDigest
        assertThat(messageDigestNode.getKind()).isEqualTo(MessageDigest.class);
        assertThat(messageDigestNode.asString()).isEqualTo(digestName);
        assertThat(messageDigestNode.getLibrary()).contains("openssl");
        assertThat(messageDigestNode.getChildren()).hasSize(4);

        // DigestSize under MessageDigest
        INode digestSizeNode = messageDigestNode.getChildren().get(DigestSize.class);
        assertThat(digestSizeNode).isNotNull();
        assertThat(digestSizeNode.asString()).isEqualTo(String.valueOf(digestSize));

        // BlockSize under MessageDigest
        INode blockSizeNode = messageDigestNode.getChildren().get(BlockSize.class);
        assertThat(blockSizeNode).isNotNull();
        assertThat(blockSizeNode.asString()).isEqualTo(String.valueOf(blockSize));

        // Oid under MessageDigest
        INode oidNode = messageDigestNode.getChildren().get(Oid.class);
        assertThat(oidNode).isNotNull();
        assertThat(oidNode.asString()).isEqualTo(oid);

        // Digest under MessageDigest
        INode digestNode = messageDigestNode.getChildren().get(Digest.class);
        assertThat(digestNode).isNotNull();
        assertThat(digestNode.getChildren()).isEmpty();
    }
}
