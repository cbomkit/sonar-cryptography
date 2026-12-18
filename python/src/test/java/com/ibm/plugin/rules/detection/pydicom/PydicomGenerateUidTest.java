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
package com.ibm.plugin.rules.detection.pydicom;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.rule.version.LibrarySelection;
import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.mapper.model.DigestSize;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.functionality.Digest;
import com.ibm.plugin.TestBase;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PydicomGenerateUidTest extends TestBase {

    private static final String FIXTURES = "src/test/files/rules/detection/pydicom/";

    @AfterEach
    void resetSelection() {
        LibrarySelections.reset();
    }

    @Test
    void reportsOnlyCertainHashesWithoutARelease() {
        PythonCheckVerifier.verify(FIXTURES + "PydicomGenerateUidTestFile.py", this);
    }

    @ParameterizedTest
    @ValueSource(strings = {"1.3.0", "2.4.4"})
    void hashesDefaultSourcesButSkipsUuidGeneration(String release) {
        LibrarySelections.set(LibrarySelection.parse("pydicom@" + release));
        PythonCheckVerifier.verify(FIXTURES + "PydicomLegacyTestFile.py", this);
    }

    @Test
    void generatesRandomSuffixesInsteadOfHashingDefaultSourcesSinceThree() {
        LibrarySelections.set(LibrarySelection.parse("pydicom@3.0.0"));
        PythonCheckVerifier.verify(FIXTURES + "PydicomGenerateUidTestFile.py", this);
    }

    @Test
    void hashesEvenWithNonePrefixBeforeUuidSupport() {
        LibrarySelections.set(LibrarySelection.parse("pydicom@1.2.2"));
        PythonCheckVerifier.verify(FIXTURES + "PydicomBeforeUuidTestFile.py", this);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore,
            @Nonnull List<INode> nodes) {
        /*
         * Detection Store
         */
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(DigestContext.class);
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        IValue<Tree> value0 = detectionStore.getDetectionValues().get(0);
        assertThat(value0).isInstanceOf(ValueAction.class);
        assertThat(value0.asString()).isEqualTo("SHA512");
        assertThat(detectionStore.getChildren()).isEmpty();

        /*
         * Translation
         */
        assertThat(nodes).hasSize(1);
        INode hash = nodes.get(0);
        assertThat(hash.getLibrary()).contains("pydicom");
        assertThat(hash.getKind()).isEqualTo(MessageDigest.class);
        assertThat(hash.asString()).isEqualTo("SHA-512");
        assertThat(hash.getChildren().get(Digest.class)).isNotNull();
        INode digestSize = hash.getChildren().get(DigestSize.class);
        assertThat(digestSize).isNotNull();
        assertThat(digestSize.asString()).isEqualTo("512");
        INode oid = hash.getChildren().get(Oid.class);
        assertThat(oid).isNotNull();
        assertThat(oid.asString()).isEqualTo("2.16.840.1.101.3.4.2.3");
    }
}
