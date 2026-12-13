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
import com.ibm.engine.language.go.GoScanContext;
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
import org.sonar.go.symbols.Symbol;
import org.sonar.go.testing.GoVerifier;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.checks.GoCheck;

/**
 * The standard library's HKDF and SHA-3 run unless the selection lists a Go release before 1.24,
 * which added them; golang.org/x/crypto's only when the selection lists it. Each package is matched
 * by its own rules, not by the other's, although both are named alike.
 */
class GoLibrarySelectionTest extends TestBase {

    private static final String FILE = "rules/detection/version/GoLibrarySelectionTestFile.go";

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
    void runsTheModuleRulesWhenTheModuleIsListed() {
        scan("golang.org/x/crypto@v0.31.0");
        assertThat(found)
                .containsExactlyInAnyOrder(
                        "17:none",
                        "18:none",
                        "21:golang.org/x/crypto@*",
                        "22:golang.org/x/crypto@*");
    }

    @Test
    void runsOnlyTheStandardLibraryRulesOtherwise() {
        // an id only this test declares stands in for a library of another language
        RuleSets.rulesOf(Other.class);
        scan("other@1.0");
        assertThat(found).containsExactlyInAnyOrder("17:none", "18:none");
    }

    @Test
    void skipsStandardLibraryRulesForAnEarlierGoRelease() {
        // crypto/hkdf and crypto/sha3 were added in Go 1.24
        scan("go@1.22, golang.org/x/crypto@v0.31.0");
        assertThat(found)
                .containsExactlyInAnyOrder("21:golang.org/x/crypto@*", "22:golang.org/x/crypto@*");
    }

    @Test
    void runsStandardLibraryRulesForTheGoReleaseThatAddedThem() {
        scan("go@1.24");
        // a platform's findings record no range
        assertThat(found).containsExactlyInAnyOrder("17:none", "18:none");
    }

    private void scan(@Nonnull String libraries) {
        LibrarySelections.set(LibrarySelection.parse(libraries));
        GoVerifier.verifyNoIssue(FILE, this);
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
            @Nonnull DetectionStore<GoCheck, Tree, Symbol, GoScanContext> detectionStore,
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
