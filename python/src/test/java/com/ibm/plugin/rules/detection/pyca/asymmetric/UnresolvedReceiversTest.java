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
package com.ibm.plugin.rules.detection.pyca.asymmetric;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.model.INode;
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

/** Issue #775: a key generation reached through an attribute or a parameter. */
class UnresolvedReceiversTest extends TestBase {
    private static final String PYCA = "src/test/files/rules/detection/pyca/asymmetric/";

    @Nonnull private final List<String> findings = new ArrayList<>();

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        findings.add(nodes.getFirst().asString());
    }

    @Test
    void detectsOnlyTheFamilyOfTheResolvedReceiver() {
        PythonCheckVerifier.verify(PYCA + "UnresolvedReceiversTestFile.py", this);
        // The verifier rejects extra or missing issues per line; this pins the total and order.
        assertThat(findings)
                .containsExactly(
                        "RSA",
                        "DSA",
                        "EC-secp256r1",
                        "FFDH",
                        "Ed25519",
                        "x25519",
                        "EC-secp256r1",
                        "EC-secp256r1",
                        "RSA",
                        "DSA",
                        "FFDH",
                        "Ed25519",
                        "x25519",
                        "EC-secp256r1",
                        "x25519",
                        "FFDH",
                        "EC-secp256r1");
    }

    @Test
    void ignoresTheNoneFallbackOfAnOptionalImport() {
        PythonCheckVerifier.verify(PYCA + "OptionalImportReceiversTestFile.py", this);
        assertThat(findings).containsExactly("EC-secp256r1");
    }

    @Test
    void refusesAttributesThatAnotherWriterOrClassCanChange() {
        PythonCheckVerifier.verify(PYCA + "MutableClassAttributesTestFile.py", this);
        assertThat(findings).containsExactly("EC-secp256r1", "EC-secp256r1");
    }

    @Test
    void refusesEveryAttributeInAFileWithReflectiveWrites() {
        PythonCheckVerifier.verifyNoIssue(PYCA + "ReflectiveWritesTestFile.py", this);
        assertThat(findings).isEmpty();
    }

    @Test
    void doesNotAttributeANameToOneOfSeveralWildcardImports() {
        PythonCheckVerifier.verifyNoIssue(PYCA + "NestedWildcardImportsTestFile.py", this);
        PythonCheckVerifier.verifyNoIssue(PYCA + "RelativeWildcardImportTestFile.py", this);
        assertThat(findings).isEmpty();
    }

    @Test
    void resolvesAnExactModuleThroughAClassAttribute() {
        PythonCheckVerifier.verify(
                "src/test/files/rules/detection/pycrypto/cipher/ClassAttributeReceiversTestFile.py",
                this);
        assertThat(findings).containsExactly("AES-ECB");
    }
}
