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
package com.ibm.plugin.rules.detection.version;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.version.LibraryRange;
import com.ibm.engine.rule.version.LibrarySelection;
import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.TestBase;
import com.ibm.rules.issue.Issue;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

/** Python library selection separates PyCA from both PyCryptodome namespaces. */
class PythonLibrarySelectionTest extends TestBase {

    private static final String FILE =
            "src/test/files/rules/detection/version/PythonLibrarySelectionTestFile.py";

    @LibraryVersions(library = "other", note = "test")
    static final class Other extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of();
        }
    }

    private final List<String> found = new ArrayList<>();

    @AfterEach
    void selectEveryRuleAgain() {
        LibrarySelections.reset();
    }

    @Test
    void runsTheRulesWhenCryptographyIsListed() {
        scan("cryptography@44.0.0");
        assertThat(found).containsExactly("6:cryptography@*", "13:none", "14:none");
    }

    @Test
    void selectsBothPyCryptodomeNamespacesWithoutPyca() {
        scan("pycryptodome@3.23.0");
        assertThat(found)
                .containsExactlyInAnyOrder(
                        "9:pycryptodome@*", "10:pycryptodome@*", "13:none", "14:none");
    }

    @Test
    void skipsBothLibrariesWhenNeitherIsListed() {
        // an id only this test declares stands in for a library of another language
        RuleSets.rulesOf(Other.class);
        scan("other@1.0");
        assertThat(found).containsExactly("13:none", "14:none");
    }

    @Test
    void skipsSha3BeforePython36() {
        scan("python@3.5");
        assertThat(found).containsExactly("13:none");
    }

    private void scan(@Nonnull String libraries) {
        LibrarySelections.set(LibrarySelection.parse(libraries));
        PythonCheckVerifier.verifyNoIssue(FILE, this);
    }

    @Nonnull
    @Override
    public List<Issue<Tree>> report(
            @Nonnull Tree markerTree, @Nonnull List<INode> translatedNodes) {
        return List.of();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore,
            @Nonnull List<INode> nodes) {
        if (nodes.get(0) instanceof ILocatedNode located) {
            found.add(
                    located.getDetectionContext().lineNumber()
                            + ":"
                            + located.getDetectionContext()
                                    .libraryRangeIfAny()
                                    .map(LibraryRange::notation)
                                    .orElse("none"));
        }
    }
}
