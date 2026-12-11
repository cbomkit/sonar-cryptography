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
 * Repeated initializations retain their detected ciphers and digests. The context creation has no
 * local value, so sibling parameter settings remain separate findings rather than being merged into
 * the algorithms.
 */
class OpenSSLEvpCipherContextReuseTest extends TestBase {

    private static final List<ExpectedFinding> FINDINGS =
            List.of(
                    // Standalone finding at line 5.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-128-CBC}]",
                            "BlockCipher:AES-128-CBC[BlockSize:128, Encrypt:ENCRYPT, KeyLength:128, Mode:CBC, "
                                    + "Oid:2.16.840.1.101.3.4.1.2]"),
                    // Standalone finding at line 7.
                    finding(
                            "CipherContext{CipherAction:DECRYPT}[CipherContext{ValueAction:DESede3-CBC}]",
                            "BlockCipher:DESede168-CBC[BlockSize:64, Decrypt:DECRYPT, KeyLength:168, Mode:CBC]"),
                    // Valued finding at line 5.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:AES-128-CBC}]",
                            "BlockCipher:AES-128-CBC[BlockSize:128, Encrypt:ENCRYPT, KeyLength:128, Mode:CBC, "
                                    + "Oid:2.16.840.1.101.3.4.1.2]"),
                    // Standalone finding at line 5.
                    finding(
                            "CipherContext{ValueAction:AES-128-CBC}",
                            "BlockCipher:AES-128-CBC[BlockSize:128, KeyLength:128, Mode:CBC, "
                                    + "Oid:2.16.840.1.101.3.4.1.2]"),
                    // Valued finding at line 7.
                    finding(
                            "CipherContext{CipherAction:DECRYPT}[CipherContext{ValueAction:DESede3-CBC}]",
                            "BlockCipher:DESede168-CBC[BlockSize:64, Decrypt:DECRYPT, KeyLength:168, Mode:CBC]"),
                    // Standalone finding at line 7.
                    finding(
                            "CipherContext{ValueAction:DESede3-CBC}",
                            "BlockCipher:DESede168-CBC[BlockSize:64, KeyLength:168, Mode:CBC]"),
                    // Standalone finding at line 12.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:RC4}]",
                            "StreamCipher:RC4[Encrypt:ENCRYPT]"),
                    // Valued finding at line 13.
                    finding("AlgorithmParameterContext{KeySize:128}", "KeyLength:128"),
                    // Valued finding at line 12.
                    finding(
                            "CipherContext{CipherAction:ENCRYPT}[CipherContext{ValueAction:RC4}]",
                            "StreamCipher:RC4[Encrypt:ENCRYPT]"),
                    // Standalone finding at line 12.
                    finding("CipherContext{ValueAction:RC4}", "StreamCipher:RC4"),
                    // Partial finding at line 14.
                    finding("CipherContext{CipherAction:ENCRYPT}", "Encrypt:ENCRYPT"),
                    // 19: EVP_DigestInit_ex(ctx, EVP_sha1(), NULL);
                    finding(
                            "DigestContext{ValueAction:SHA-1}",
                            "MessageDigest:SHA-1[BlockSize:512, Digest:DIGEST, DigestSize:160, "
                                    + "Oid:1.3.14.3.2.26]"),
                    // 21: EVP_DigestInit_ex(ctx, EVP_sha512(), NULL);
                    finding(
                            "DigestContext{ValueAction:SHA-512}",
                            "MessageDigest:SHA-512[BlockSize:1024, Digest:DIGEST, DigestSize:512, "
                                    + "Oid:2.16.840.1.101.3.4.2.3]"));

    private int findings = 0;

    @Test
    void test() {
        CxxVerifier.verify(
                "rules/detection/openssl/cipher/OpenSSLEvpCipherContextReuseTestFile.cc", this);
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
