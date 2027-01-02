/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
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
package com.ibm.plugin.rules.detection.pyca.aead;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Encrypt;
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

class PycaAEADConstructorTest extends TestBase {
    private final List<String> ciphers = new ArrayList<>();

    @Test
    void test() {
        PythonCheckVerifier.verify(
                "src/test/files/rules/detection/pyca/aead/PycaAEADConstructorTestFile.py", this);

        assertThat(ciphers)
                .containsExactlyInAnyOrder(
                        "14: AESGCM AES-GCM encrypt",
                        "21: AESGCM AES-GCM",
                        "28: AESGCM AES-GCM decrypt",
                        "29: AESGCM AES-GCM encrypt",
                        "34: AESOCB3 AES-OCB encrypt",
                        "37: AESSIV AES-SIV encrypt",
                        "40: AESCCM AES-CCM decrypt",
                        "43: AESGCMSIV AES-GCM-SIV encrypt",
                        "50: AESGCMSIV AES-256-GCM-SIV",
                        "51: AESOCB3 AES-192-OCB",
                        "60: AESGCM AES-GCM",
                        "62: AESGCM AES-GCM",
                        "63: AESGCM AES-GCM");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        detectionStore
                .getActionValue()
                .ifPresent(constructor -> {
                    final INode cipher = nodes.getFirst();
                    final int line = constructor.getLocation().firstToken().line();
                    ciphers.add(
                            line
                                    + ": "
                                    + constructor.asString()
                                    + " "
                                    + cipher.asString()
                                    + (cipher.hasChildOfType(Encrypt.class).isPresent()
                                            ? " encrypt"
                                            : "")
                                    + (cipher.hasChildOfType(Decrypt.class).isPresent()
                                            ? " decrypt"
                                            : ""));
                });
    }
}
