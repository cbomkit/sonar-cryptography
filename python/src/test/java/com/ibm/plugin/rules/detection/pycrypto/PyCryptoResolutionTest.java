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
package com.ibm.plugin.rules.detection.pycrypto;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.NumberOfIterations;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.plugin.TestBase;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PyCryptoResolutionTest extends TestBase {
    @Nonnull private final List<INode> findings = new ArrayList<>();

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> store,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        findings.add(nodes.get(0));
    }

    private void verify(@Nonnull String fixture) {
        PythonCheckVerifier.verify(
                "src/test/files/rules/detection/pycrypto/" + fixture + ".py", this);
    }

    @Test
    void inlineAndUniquelyAssignedReceiversContributeOnlyTheirOwnActions() {
        verify("cipher/ReceiverIsolation");
        assertThat(findings)
                .extracting(INode::asString)
                .containsExactly(
                        "AES-GCM",
                        "DES-56-ECB",
                        "SHA-256",
                        "AES-GCM",
                        "AES-ECB",
                        "AES-CBC",
                        "PRNG",
                        "AES-ECB",
                        "DES-56-ECB");
        for (int index : List.of(0, 4)) {
            assertThat(findings.get(index).getChildren())
                    .containsKey(Encrypt.class)
                    .doesNotContainKey(Decrypt.class);
        }
        for (int index : List.of(1, 3, 5)) {
            assertThat(findings.get(index).getChildren())
                    .containsKey(Decrypt.class)
                    .doesNotContainKey(Encrypt.class);
        }
        for (int index : List.of(7, 8)) {
            assertThat(findings.get(index).getChildren())
                    .doesNotContainKeys(Encrypt.class, Decrypt.class);
        }
    }

    @Test
    void onlyTheSignedHashContributesToTheSignature() {
        verify("signature/SignatureIsolation");
        assertThat(findings)
                .extracting(INode::asString)
                .containsExactly("SHA-256", "MD5", "RSA-PKCS1-1.5-SHA-256", "EdDSA");
        var signed = findings.get(2).getChildren();
        assertThat(signed).containsKey(Sign.class).doesNotContainKey(Verify.class);
        assertThat(signed.get(MessageDigest.class).asString()).isEqualTo("SHA-256");
        assertThat(findings.get(3).getChildren())
                .containsKey(Verify.class)
                .doesNotContainKeys(Sign.class, MessageDigest.class);
    }

    @Test
    void hmacDistinguishesDefaultExplicitAndUnknownDigests() {
        verify("mac/DigestArguments");
        assertThat(findings)
                .extracting(INode::asString)
                .containsExactly(
                        "HMAC",
                        "HMAC-MD5",
                        "HMAC-MD5",
                        "HMAC-SHA-256",
                        "HMAC-SHA-1",
                        "HMAC-SHA-256",
                        "SHA-256",
                        "HMAC",
                        "SHA-512/256",
                        "HMAC-SHA-512/256",
                        "HMAC-MD5",
                        "HMAC-MD5",
                        "HMAC");
        for (int index : List.of(0, 7, 12)) {
            assertThat(findings.get(index).getChildren()).doesNotContainKey(MessageDigest.class);
        }
        for (int index : List.of(1, 10, 11)) {
            assertThat(
                            findings.get(index)
                                    .hasChildOfType(MessageDigest.class)
                                    .map(INode::getOrigin))
                    .contains(NodeOrigin.DEFAULT);
        }
        assertThat(findings.get(2).getChildren().get(MessageDigest.class).getOrigin())
                .isEqualTo(NodeOrigin.DETECTED);
    }

    @Test
    void kdfArgumentsAreWholeCheckedIntegersOrAbsent() {
        verify("kdf/NumericArguments");
        assertThat(findings)
                .extracting(INode::asString)
                .containsExactly(
                        "PBKDF2",
                        "PBKDF2",
                        "PBKDF2",
                        "PBKDF2",
                        "PBKDF2",
                        "PBKDF2",
                        "PBKDF2",
                        "HKDF-SHA-256",
                        "HKDF-SHA-256",
                        "PBKDF2");
        assertThat(findings.get(0).getChildren().get(NumberOfIterations.class).asString())
                .isEqualTo("100000");
        for (int index : List.of(1, 4, 5, 6, 8)) {
            assertThat(findings.get(index).getChildren())
                    .doesNotContainKeys(KeyLength.class, NumberOfIterations.class);
        }
        for (int index : List.of(2, 3)) {
            var parameters = findings.get(index).getChildren();
            assertThat(parameters.get(KeyLength.class).asString()).isEqualTo("256");
            assertThat(parameters.get(NumberOfIterations.class).asString()).isEqualTo("1000000");
        }
        assertThat(findings.get(7).getChildren().get(KeyLength.class).asString()).isEqualTo("256");
        assertThat(findings.get(9).getChildren().get(NumberOfIterations.class).asString())
                .isEqualTo("16384");
    }
}
