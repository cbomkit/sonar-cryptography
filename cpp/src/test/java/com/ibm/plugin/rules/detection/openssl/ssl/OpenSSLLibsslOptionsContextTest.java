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
package com.ibm.plugin.rules.detection.openssl.ssl;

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
 * Repeated matches of an option rule keep their disabled-version values in the same store. Empty
 * context and connection parents select their valued children independently, so separate method,
 * version-bound, and option stores no longer merge into one protocol finding.
 */
class OpenSSLLibsslOptionsContextTest extends TestBase {

    private static final List<ExpectedFinding> FINDINGS =
            List.of(
                    // Valued finding at line 6.
                    finding(
                            "ProtocolContext{Protocol:TLSv1.0, Protocol:TLSv1.1}",
                            "TLS:TLSv1.1[Version:1.1]",
                            "TLS:TLSv1.0[Version:1.0]"),
                    // Standalone finding at line 4.
                    finding("ProtocolContext{ValueAction:TLS}", "TLS:TLS"),
                    // Standalone finding at line 12.
                    finding("ProtocolContext{ValueAction:TLS}", "TLS:TLS"),
                    // Standalone finding at line 6.
                    finding("ProtocolContext{Protocol:TLSv1.0}", "TLS:TLSv1.1[Version:1.1]"),
                    // Standalone finding at line 7.
                    finding("ProtocolContext{Protocol:TLSv1.1}", "TLS:TLSv1.0[Version:1.0]"),
                    // Valued finding at line 13.
                    finding(
                            "ProtocolContext{Protocol:TLSv1.0, Protocol:TLSv1.3}",
                            "TLS:TLSv1.1[Version:1.1]",
                            "TLS:TLSv1.2[Version:1.2]"),
                    // Standalone finding at line 19.
                    finding("ProtocolContext{ValueAction:TLS}", "TLS:TLS"),
                    // Standalone finding at line 27.
                    finding("ProtocolContext{ValueAction:TLS}", "TLS:TLS"),
                    // Standalone finding at line 13.
                    finding("ProtocolContext{Protocol:TLSv1.0}", "TLS:TLSv1.1[Version:1.1]"),
                    // Standalone finding at line 14.
                    finding("ProtocolContext{Protocol:TLSv1.3}", "TLS:TLSv1.2[Version:1.2]"),
                    // Standalone finding at line 20.
                    finding(
                            "ProtocolContext{Protocol:TLSv1.0:TLSv1.1}",
                            "TLS:TLSv1.2[Version:1.2]"),
                    // Standalone finding at line 22.
                    finding("ProtocolContext{Protocol:TLSv1.2}", "TLS:TLSv1.1[Version:1.1]"),
                    // Standalone finding at line 35.
                    finding("ProtocolContext{ValueAction:TLS}", "TLS:TLS"),
                    // Standalone finding at line 41.
                    finding("ProtocolContext{ValueAction:TLS}", "TLS:TLS"),
                    // Valued finding at line 20.
                    finding(
                            "ProtocolContext{Protocol:TLSv1.0:TLSv1.1}",
                            "TLS:TLSv1.2[Version:1.2]"),
                    // Valued finding at line 22.
                    finding("ProtocolContext{Protocol:TLSv1.2}", "TLS:TLSv1.1[Version:1.1]"),
                    // Standalone finding at line 28.
                    finding("ProtocolContext{Protocol:TLSv1.2}", "TLS:TLSv1.2[Version:1.2]"),
                    // Valued finding at line 29.
                    finding(
                            "ProtocolContext{Protocol:TLSv1.0, Protocol:TLSv1.1}",
                            "TLS:TLSv1.1[Version:1.1]",
                            "TLS:TLSv1.0[Version:1.0]"),
                    // Valued finding at line 27.
                    finding("ProtocolContext{ValueAction:TLS}", "TLS:TLS"),
                    // Valued finding at line 27.
                    finding("ProtocolContext{ValueAction:TLS}", "TLS:TLS"),
                    // Standalone finding at line 43.
                    finding("ProtocolContext{Protocol:TLSv1.2}", "TLS:TLSv1.2[Version:1.2]"),
                    // Standalone finding at line 29.
                    finding("ProtocolContext{Protocol:TLSv1.0}", "TLS:TLSv1.1[Version:1.1]"),
                    // Standalone finding at line 30.
                    finding("ProtocolContext{Protocol:TLSv1.1}", "TLS:TLSv1.0[Version:1.0]"),
                    // Valued finding at line 35.
                    finding("ProtocolContext{ValueAction:TLS}", "TLS:TLS"),
                    // Valued finding at line 35.
                    finding("ProtocolContext{ValueAction:TLS}", "TLS:TLS"),
                    // Valued finding at line 43.
                    finding("ProtocolContext{Protocol:TLSv1.2}", "TLS:TLSv1.2[Version:1.2]"),
                    // Standalone finding at line 42.
                    finding("ProtocolContext{Protocol:TLSv1.0}", "TLS:TLSv1.1[Version:1.1]"),
                    // Valued finding at line 41.
                    finding("ProtocolContext{ValueAction:TLS}", "TLS:TLS"),
                    // Valued finding at line 41.
                    finding("ProtocolContext{ValueAction:TLS}", "TLS:TLS"),
                    // Standalone finding at line 49.
                    finding("ProtocolContext{Protocol:TLSv1.0}", "TLS:TLSv1.1[Version:1.1]"),
                    // Valued finding at line 43.
                    finding("ProtocolContext{Protocol:TLSv1.2}", "TLS:TLSv1.2[Version:1.2]"),
                    // Valued finding at line 49.
                    finding("ProtocolContext{Protocol:TLSv1.0}", "TLS:TLSv1.1[Version:1.1]"),
                    // Standalone finding at line 48.
                    finding("ProtocolContext{ValueAction:TLSv1.2}", "TLS:TLSv1.2[Version:1.2]"),
                    // Valued finding at line 48.
                    finding("ProtocolContext{ValueAction:TLSv1.2}", "TLS:TLSv1.2[Version:1.2]"),
                    // Valued finding at line 49.
                    finding("ProtocolContext{Protocol:TLSv1.0}", "TLS:TLSv1.1[Version:1.1]"));

    private int findings = 0;

    @Test
    void test() {
        CxxVerifier.verify(
                "rules/detection/openssl/ssl/OpenSSLLibsslOptionsContextTestFile.cc", this);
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
