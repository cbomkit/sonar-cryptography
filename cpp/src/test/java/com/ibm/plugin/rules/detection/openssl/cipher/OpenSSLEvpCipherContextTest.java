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
package com.ibm.plugin.rules.detection.openssl.cipher;

import static com.ibm.plugin.ExpectedFinding.assertAllReported;
import static com.ibm.plugin.ExpectedFinding.assertFinding;
import static com.ibm.plugin.ExpectedFinding.finding;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.language.cxx.CxxTraceTarget;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.CxxVerifier;
import com.ibm.plugin.ExpectedFinding;
import com.ibm.plugin.TestBase;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

/**
 * A cipher context ({@code EVP_CIPHER_CTX_new}) has no local value. Its valued initialization and
 * parameter children are separate findings. An initialization on an externally supplied context
 * still reports its cipher, and an initialization without a cipher still yields a partial finding
 * without an inventory issue.
 */
class OpenSSLEvpCipherContextTest extends TestBase {

    private static final List<ExpectedFinding> FINDINGS =
            List.of(
                    // Standalone finding at line 5.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-256-GCM}]",
                            "AuthenticatedEncryption:AES-256-GCM[BlockSize:128, Encrypt:ENCRYPT, KeyLength:256, "
                                    + "Mode:GCM, Oid:2.16.840.1.101.3.4.1.46]"),
                    // Valued finding at line 6.
                    finding(
                            "AlgorithmParameterContext{InitializationVectorSize:96, TagSize:128}",
                            "InitializationVectorLength:96",
                            "TagLength:128"),
                    // Valued finding at line 5.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-256-GCM}]",
                            "AuthenticatedEncryption:AES-256-GCM[BlockSize:128, Encrypt:ENCRYPT, KeyLength:256, "
                                    + "Mode:GCM, Oid:2.16.840.1.101.3.4.1.46]"),
                    // Standalone finding at line 5.
                    finding(
                            "CipherContext{ValueAction:AES-256-GCM}",
                            "AuthenticatedEncryption:AES-256-GCM[BlockSize:128, KeyLength:256, Mode:GCM, "
                                    + "Oid:2.16.840.1.101.3.4.1.46]"),
                    // Partial finding at line 7.
                    finding("CipherContext{CipherAction:ENCRYPT}", "Encrypt:ENCRYPT"),
                    // Standalone finding at line 15.
                    finding(
                            "CipherContext{CipherAction:DECRYPT}[CipherContext{ValueAction:RC4}]",
                            "StreamCipher:RC4[Decrypt:DECRYPT]"),
                    // Valued finding at line 16.
                    finding("AlgorithmParameterContext{KeySize:256}", "KeyLength:256"),
                    // Valued finding at line 15.
                    finding(
                            "CipherContext{CipherAction:DECRYPT}[CipherContext{ValueAction:RC4}]",
                            "StreamCipher:RC4[Decrypt:DECRYPT]"),
                    // Standalone finding at line 15.
                    finding("CipherContext{ValueAction:RC4}", "StreamCipher:RC4"),
                    // Partial finding at line 17.
                    finding("CipherContext{CipherAction:DECRYPT}", "Decrypt:DECRYPT"),
                    // 22: EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, NULL, NULL);
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-128-CBC}]",
                            "BlockCipher:AES-128-CBC[BlockSize:128, Encrypt:ENCRYPT, KeyLength:128, "
                                    + "Mode:CBC, Oid:2.16.840.1.101.3.4.1.2]"),
                    // Standalone finding at line 22.
                    finding(
                            "CipherContext{ValueAction:AES-128-CBC}",
                            "BlockCipher:AES-128-CBC[BlockSize:128, KeyLength:128, Mode:CBC, "
                                    + "Oid:2.16.840.1.101.3.4.1.2]"),
                    // 32: EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, NULL, NULL);
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:ChaCha20}]",
                            "StreamCipher:ChaCha20[Encrypt:ENCRYPT]"),
                    // Standalone finding at line 32.
                    finding("CipherContext{ValueAction:ChaCha20}", "StreamCipher:ChaCha20"),
                    // Partial finding at line 36.
                    finding("CipherContext{CipherAction:ENCRYPT}", "Encrypt:ENCRYPT"));

    private int findings = 0;

    @Test
    void test() {
        CxxVerifier.verify(
                "rules/detection/openssl/cipher/OpenSSLEvpCipherContextTestFile.cc", this);
        assertAllReported(FINDINGS, findings);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull
                    DetectionStore<
                                    SquidCheck<?>,
                                    AstNode,
                                    CxxTraceTarget,
                                    SquidAstVisitorContext<? extends Grammar>>
                            detectionStore,
            @Nonnull List<INode> nodes) {
        findings++;
        assertFinding(FINDINGS, findingId, detectionStore, nodes);
    }
}
