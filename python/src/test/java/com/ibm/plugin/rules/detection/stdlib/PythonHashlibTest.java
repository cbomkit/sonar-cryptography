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
package com.ibm.plugin.rules.detection.stdlib;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.functionality.Digest;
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

class PythonHashlibTest extends TestBase {
    private final List<String> found = new ArrayList<>();

    @Test
    void resolvesImportedConstructorsAndKnownNamesOncePerCall() {
        PythonCheckVerifier.verify(
                "src/test/files/rules/detection/stdlib/HashlibTestFile.py", this);
        assertThat(found)
                .containsExactly(
                        "MD5",
                        "MD5",
                        "SHA-1",
                        "SHA-256",
                        "MD5",
                        "SHA-512",
                        "SHA-384",
                        "SHAKE256",
                        "SHA3-256",
                        "SHAKE128",
                        "BLAKE2b",
                        "BLAKE2s",
                        "SHA-224",
                        "SHA-384",
                        "SHA-512",
                        "SHA3-224",
                        "SHA3-384",
                        "SHA3-512",
                        "SHAKE256");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore,
            @Nonnull List<INode> nodes) {
        for (INode node : nodes) {
            assertThat(node.getLibrary()).contains("python");
            assertThat(node.hasChildOfType(Digest.class)).isPresent();
            assertThat(((ILocatedNode) node).getDetectionContext().libraryRangeIfAny()).isEmpty();
            found.add(node.asString());
        }
    }
}
