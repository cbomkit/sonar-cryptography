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
package com.ibm.plugin.rules.detection.dotnet;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.language.csharp.CSharpCheck;
import com.ibm.engine.language.csharp.CSharpScanContext;
import com.ibm.engine.language.csharp.CSharpSymbol;
import com.ibm.engine.language.csharp.tree.CSharpTree;
import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.Oid;
import com.ibm.plugin.CSharpVerifier;
import com.ibm.plugin.TestBase;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;

/**
 * The feedback size set on a .NET cipher is the feedback width of its CFB or OFB mode, which gets
 * the AES OID of CFB only for the registered width of 128 bits (#705).
 */
class DotNetAESFeedbackSizeTest extends TestBase {

    private final List<String> found = new ArrayList<>();

    @Test
    void test() throws Exception {
        CSharpVerifier.verify("rules/detection/dotnet/DotNetAESFeedbackSizeTestFile.cs", this);
        assertThat(found)
                .containsExactly(
                        // the reviewed case: FeedbackSize = 8 is CFB8, which has no OID
                        "AES-128-CFB8 mode=CFB8 block=128 oid=2.16.840.1.101.3.4.1",
                        // 128 bits is the full block, which CFB means without a width
                        "AES-128-CFB mode=CFB block=128 oid=2.16.840.1.101.3.4.1.4",
                        // Known gap: the default feedback of Aes is 8 bits, Rijndael's 128
                        "AES-128-CFB mode=CFB block=128 oid=2.16.840.1.101.3.4.1.4",
                        // Known gap: the feedback argument of EncryptCfb is not read
                        "AES-128-CFB-None mode=CFB block=128 oid=2.16.840.1.101.3.4.1.4",
                        "DESede-CFB8 mode=CFB8 block=64 oid=-",
                        // without a CFB or OFB mode, .NET ignores the feedback size
                        "AES-128 mode=- block=128 oid=2.16.840.1.101.3.4.1");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull
                    DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext>
                            detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        final INode cipher = nodes.get(0);
        found.add(
                cipher.asString()
                        + " mode="
                        + child(cipher, Mode.class)
                        + " block="
                        + child(cipher, BlockSize.class)
                        + " oid="
                        + child(cipher, Oid.class));
    }

    @Nonnull
    private static String child(@Nonnull INode node, @Nonnull Class<? extends INode> kind) {
        return node.hasChildOfType(kind).map(INode::asString).orElse("-");
    }
}
