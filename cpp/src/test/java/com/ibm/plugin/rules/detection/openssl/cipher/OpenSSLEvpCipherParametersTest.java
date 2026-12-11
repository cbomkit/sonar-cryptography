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
 * The parameters set on a cipher context ({@link OpenSSLEvpCipherParameters}): the {@code
 * EVP_CIPHER_CTX_ctrl} command, by name or by value, selects whether its argument is the key
 * length, the RC2 effective key bits, the IV length or the tag length ({@link
 * OpenSSLCipherCtrlFactory}); other commands set no parameter. {@code EVP_CIPHER_CTX_set_padding}
 * captures the numeric flag; translation enables PKCS#7 for nonzero values and reports no padding
 * for zero.
 */
class OpenSSLEvpCipherParametersTest extends TestBase {

    private static final List<ExpectedFinding> FINDINGS =
            List.of(
                    // Standalone finding at line 5.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:BLOWFISH-CBC}]",
                            "BlockCipher:Blowfish-128-CBC[Encrypt:ENCRYPT, KeyLength:128, Mode:CBC]"),
                    // Valued finding at line 6.
                    finding("AlgorithmParameterContext{KeySize:128}", "KeyLength:128"),
                    // Valued finding at line 5.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:BLOWFISH-CBC}]",
                            "BlockCipher:Blowfish-128-CBC[Encrypt:ENCRYPT, KeyLength:128, Mode:CBC]"),
                    // Standalone finding at line 5.
                    finding(
                            "CipherContext{ValueAction:BLOWFISH-CBC}",
                            "BlockCipher:Blowfish-128-CBC[KeyLength:128, Mode:CBC]"),
                    // Standalone finding at line 11.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:RC2-CBC}]",
                            "BlockCipher:RC2-128-CBC[Encrypt:ENCRYPT, KeyLength:128, Mode:CBC]"),
                    // Valued finding at line 12.
                    finding("AlgorithmParameterContext{KeySize:40}", "KeyLength:40"),
                    // Valued finding at line 11.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:RC2-CBC}]",
                            "BlockCipher:RC2-128-CBC[Encrypt:ENCRYPT, KeyLength:128, Mode:CBC]"),
                    // Standalone finding at line 11.
                    finding(
                            "CipherContext{ValueAction:RC2-CBC}",
                            "BlockCipher:RC2-128-CBC[KeyLength:128, Mode:CBC]"),
                    // Standalone finding at line 17.
                    finding(
                            "CipherContext{CipherAction:DECRYPT}[CipherContext{ValueAction:AES-128-GCM}]",
                            "AuthenticatedEncryption:AES-128-GCM[BlockSize:128, Decrypt:DECRYPT, KeyLength:128, "
                                    + "Mode:GCM, Oid:2.16.840.1.101.3.4.1.6]"),
                    // Valued finding at line 18.
                    finding(
                            "AlgorithmParameterContext{InitializationVectorSize:128, TagSize:96}",
                            "InitializationVectorLength:128",
                            "TagLength:96"),
                    // Valued finding at line 17.
                    finding(
                            "CipherContext{CipherAction:DECRYPT}[CipherContext{ValueAction:AES-128-GCM}]",
                            "AuthenticatedEncryption:AES-128-GCM[BlockSize:128, Decrypt:DECRYPT, KeyLength:128, "
                                    + "Mode:GCM, Oid:2.16.840.1.101.3.4.1.6]"),
                    // Standalone finding at line 17.
                    finding(
                            "CipherContext{ValueAction:AES-128-GCM}",
                            "AuthenticatedEncryption:AES-128-GCM[BlockSize:128, KeyLength:128, Mode:GCM, "
                                    + "Oid:2.16.840.1.101.3.4.1.6]"),
                    // Standalone finding at line 24.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-128-CCM}]",
                            "AuthenticatedEncryption:AES-128-CCM[BlockSize:128, Encrypt:ENCRYPT, KeyLength:128, "
                                    + "Mode:CCM, Oid:2.16.840.1.101.3.4.1.7]"),
                    // Valued finding at line 25.
                    finding(
                            "AlgorithmParameterContext{InitializationVectorSize:56, TagSize:64}",
                            "InitializationVectorLength:56",
                            "TagLength:64"),
                    // Valued finding at line 24.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-128-CCM}]",
                            "AuthenticatedEncryption:AES-128-CCM[BlockSize:128, Encrypt:ENCRYPT, KeyLength:128, "
                                    + "Mode:CCM, Oid:2.16.840.1.101.3.4.1.7]"),
                    // Standalone finding at line 24.
                    finding(
                            "CipherContext{ValueAction:AES-128-CCM}",
                            "AuthenticatedEncryption:AES-128-CCM[BlockSize:128, KeyLength:128, Mode:CCM, "
                                    + "Oid:2.16.840.1.101.3.4.1.7]"),
                    // Standalone finding at line 31.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-256-GCM}]",
                            "AuthenticatedEncryption:AES-256-GCM[BlockSize:128, Encrypt:ENCRYPT, KeyLength:256, "
                                    + "Mode:GCM, Oid:2.16.840.1.101.3.4.1.46]"),
                    // Valued finding at line 32.
                    finding(
                            "AlgorithmParameterContext{InitializationVectorSize:64, TagSize:112}",
                            "InitializationVectorLength:64",
                            "TagLength:112"),
                    // Standalone finding at line 38.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-256-GCM}]",
                            "AuthenticatedEncryption:AES-256-GCM[BlockSize:128, Encrypt:ENCRYPT, KeyLength:256, "
                                    + "Mode:GCM, Oid:2.16.840.1.101.3.4.1.46]"),
                    // Standalone finding at line 31.
                    finding(
                            "CipherContext{ValueAction:AES-256-GCM}",
                            "AuthenticatedEncryption:AES-256-GCM[BlockSize:128, KeyLength:256, Mode:GCM, "
                                    + "Oid:2.16.840.1.101.3.4.1.46]"),
                    // Valued finding at line 38.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-256-GCM}]",
                            "AuthenticatedEncryption:AES-256-GCM[BlockSize:128, Encrypt:ENCRYPT, KeyLength:256, "
                                    + "Mode:GCM, Oid:2.16.840.1.101.3.4.1.46]"),
                    // Valued finding at line 38.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-256-GCM}]",
                            "AuthenticatedEncryption:AES-256-GCM[BlockSize:128, Encrypt:ENCRYPT, KeyLength:256, "
                                    + "Mode:GCM, Oid:2.16.840.1.101.3.4.1.46]"),
                    // Standalone finding at line 38.
                    finding(
                            "CipherContext{ValueAction:AES-256-GCM}",
                            "AuthenticatedEncryption:AES-256-GCM[BlockSize:128, KeyLength:256, Mode:GCM, "
                                    + "Oid:2.16.840.1.101.3.4.1.46]"),
                    // Standalone finding at line 45.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-128-CBC}]",
                            "BlockCipher:AES-128-CBC[BlockSize:128, Encrypt:ENCRYPT, KeyLength:128, Mode:CBC, "
                                    + "Oid:2.16.840.1.101.3.4.1.2]"),
                    // Valued finding at line 46.
                    finding("AlgorithmParameterContext{AlgorithmParameter:1}", "Padding:PKCS7"),
                    // Standalone finding at line 51.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-128-CBC}]",
                            "BlockCipher:AES-128-CBC[BlockSize:128, Encrypt:ENCRYPT, KeyLength:128, Mode:CBC, "
                                    + "Oid:2.16.840.1.101.3.4.1.2]"),
                    // Standalone finding at line 45.
                    finding(
                            "CipherContext{ValueAction:AES-128-CBC}",
                            "BlockCipher:AES-128-CBC[BlockSize:128, KeyLength:128, Mode:CBC, "
                                    + "Oid:2.16.840.1.101.3.4.1.2]"),
                    // Valued finding at line 51.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-128-CBC}]",
                            "BlockCipher:AES-128-CBC[BlockSize:128, Encrypt:ENCRYPT, KeyLength:128, Mode:CBC, "
                                    + "Oid:2.16.840.1.101.3.4.1.2]"),
                    // Disabling padding is captured, but produces no padding node.
                    finding("AlgorithmParameterContext{AlgorithmParameter:0}"),
                    // Valued finding at line 51.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-128-CBC}]",
                            "BlockCipher:AES-128-CBC[BlockSize:128, Encrypt:ENCRYPT, KeyLength:128, Mode:CBC, "
                                    + "Oid:2.16.840.1.101.3.4.1.2]"),
                    // Standalone finding at line 51.
                    finding(
                            "CipherContext{ValueAction:AES-128-CBC}",
                            "BlockCipher:AES-128-CBC[BlockSize:128, KeyLength:128, Mode:CBC, "
                                    + "Oid:2.16.840.1.101.3.4.1.2]"));

    private int findings = 0;

    @Test
    void test() {
        CxxVerifier.verify(
                "rules/detection/openssl/cipher/OpenSSLEvpCipherParametersTestFile.cc", this);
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
