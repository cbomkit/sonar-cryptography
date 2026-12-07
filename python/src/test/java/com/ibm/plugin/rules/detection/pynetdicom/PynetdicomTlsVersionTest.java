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
package com.ibm.plugin.rules.detection.pynetdicom;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.plugin.TestBase;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PynetdicomTlsVersionTest extends TestBase {

    /**
     * The node expected beneath DICOM for each finding, in the order of the test file: a TLS
     * version, "TLS" for TLS without a version, "SSLv3" for an SSL protocol, "-" for nothing.
     */
    private static final List<String> EXPECTED =
            List.of(
                    // a version is stated
                    "TLSv1.2",
                    "TLSv1.1",
                    "TLSv1.0",
                    "TLSv1.3",
                    "TLSv1.2",
                    "TLSv1.2",
                    "SSLv3",
                    // TLS without a version
                    "TLS",
                    "TLS",
                    "TLS",
                    "TLS",
                    "TLS",
                    "TLS",
                    "TLS",
                    "TLS",
                    "TLS",
                    "TLS",
                    // no TLS
                    "-");

    @Test
    void test() {
        PythonCheckVerifier.verify(
                "src/test/files/rules/detection/pynetdicom/PynetdicomTlsVersionTestFile.py", this);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore,
            @Nonnull List<INode> nodes) {
        /*
         * Detection Store
         */
        final String expected = EXPECTED.get(findingId);
        assertThat(detectionStore.getChildren()).hasSize("-".equals(expected) ? 0 : 1);

        /*
         * Translation
         */
        assertThat(nodes).hasSize(1);
        INode protocolNode = nodes.get(0);
        assertThat(protocolNode.asString()).isEqualTo("DICOM");
        if ("-".equals(expected)) {
            assertThat(protocolNode.getChildren()).as("finding %d", findingId).isEmpty();
            return;
        }
        assertThat(protocolNode.getChildren()).as("finding %d", findingId).hasSize(1);
        if (expected.startsWith("SSL")) {
            assertThat(protocolNode.getChildren().get(TLS.class)).isNull();
            INode sslNode = protocolNode.getChildren().get(Protocol.class);
            assertThat(sslNode).isNotNull();
            assertThat(sslNode.asString()).isEqualTo(expected);
            return;
        }
        INode tlsNode = protocolNode.getChildren().get(TLS.class);
        assertThat(tlsNode).isNotNull();
        assertThat(tlsNode.asString()).as("finding %d", findingId).isEqualTo(expected);
        INode versionNode = tlsNode.getChildren().get(Version.class);
        if ("TLS".equals(expected)) {
            assertThat(versionNode).as("finding %d", findingId).isNull();
        } else {
            assertThat(versionNode).isNotNull();
            assertThat(versionNode.asString()).isEqualTo(expected.substring("TLSv".length()));
        }
    }
}
