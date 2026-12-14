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
package com.ibm.plugin.rules.detection.openssl;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.language.csharp.CSharpCheck;
import com.ibm.engine.language.csharp.CSharpScanContext;
import com.ibm.engine.language.csharp.CSharpSymbol;
import com.ibm.engine.language.csharp.tree.CSharpTree;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.collections.CipherSuiteCollection;
import com.ibm.plugin.CSharpVerifier;
import com.ibm.plugin.TestBase;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;

class OpenSslCipherSelectionTest extends TestBase {
    private final List<INode> found = new ArrayList<>();

    @Test
    void bindsTheSelectionByKeywordAndTheVersionBySetter() throws Exception {
        CSharpVerifier.verify("rules/detection/openssl/OpenSslCipherSelectionTestFile.cs", this);

        assertThat(found)
                .extracting(INode::asString)
                .containsExactly("TLS", "TLS", "TLSv1.3", "TLSv1.3");
        assertNoChild(found.get(0), Version.class);
        assertNoChild(found.get(1), Version.class);
        assertChild(found.get(0), CipherSuiteCollection.class, "[TLS_RSA_WITH_AES_128_CBC_SHA]");
        assertChild(
                found.get(1),
                CipherSuiteCollection.class,
                "[TLS_RSA_WITH_AES_128_CBC_SHA, TLS_RSA_WITH_3DES_EDE_CBC_SHA]");
        assertChild(found.get(2), CipherSuiteCollection.class, "[TLS_AES_128_GCM_SHA256]");
        assertChild(found.get(3), CipherSuiteCollection.class, "[TLS_CHACHA20_POLY1305_SHA256]");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull
                    DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext>
                            detectionStore,
            @Nonnull List<INode> nodes) {
        found.addAll(nodes);
    }
}
