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
import com.ibm.engine.language.csharp.CSharpCheck;
import com.ibm.engine.language.csharp.CSharpScanContext;
import com.ibm.engine.language.csharp.CSharpSymbol;
import com.ibm.engine.language.csharp.tree.CSharpTree;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.version.LibraryRange;
import com.ibm.engine.rule.version.LibrarySelection;
import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.CSharpVerifier;
import com.ibm.plugin.TestBase;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * .NET's own rules run unless the selection lists a .NET release before the one that added their
 * API; a library's only when it is listed.
 */
class CSharpLibrarySelectionTest extends TestBase {

    private static final String FILE = "rules/detection/version/CSharpLibrarySelectionTestFile.cs";

    @LibraryVersions(library = "other", note = "test")
    static final class Other extends DetectionRuleSet<CSharpTree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<CSharpTree>> buildRules() {
            return List.of();
        }
    }

    private final List<String> found = new ArrayList<>();

    @AfterEach
    void selectEveryRuleAgain() {
        LibrarySelections.reset();
    }

    @Test
    void runsTheRulesOfAListedLibrary() throws Exception {
        scan("mailkit@4.8.0");
        assertThat(found).containsExactlyInAnyOrder("10:none", "16:mailkit@*", "22:none");
    }

    @Test
    void skipsTheRulesOfALibraryNotListed() throws Exception {
        // an id only this test declares stands in for a library of another language
        RuleSets.rulesOf(Other.class);
        scan("other@1.0");
        assertThat(found).containsExactlyInAnyOrder("10:none", "22:none");
    }

    @Test
    void skipsPlatformRulesForAnEarlierDotNetRelease() throws Exception {
        // SHA3_256 was added in .NET 8
        scan("dotnet@7");
        assertThat(found).containsExactly("10:none");
    }

    @Test
    void runsPlatformRulesForTheDotNetReleaseThatAddedThem() throws Exception {
        scan("dotnet@8");
        assertThat(found).containsExactlyInAnyOrder("10:none", "22:none");
    }

    private void scan(@Nonnull String libraries) throws Exception {
        LibrarySelections.set(LibrarySelection.parse(libraries));
        CSharpVerifier.verify(FILE, this);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull
                    DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext>
                            detectionStore,
            @Nonnull List<INode> nodes) {
        if (!nodes.isEmpty() && nodes.get(0) instanceof ILocatedNode located) {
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
