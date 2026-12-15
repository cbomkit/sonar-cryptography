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
package com.ibm.plugin.rules.detection.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.version.LibraryRange;
import com.ibm.engine.rule.version.LibrarySelection;
import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.mapper.model.ContextualEvidence;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.TestBase;
import com.ibm.plugin.rules.detection.JavaDetectionRules;
import com.ibm.rules.issue.Issue;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

/** Platform auth rules run under any selection; a library's run only when it is listed. */
class AuthLibrarySelectionTest extends TestBase {

    private static final String SPRING =
            "src/test/files/rules/detection/auth/SpringPrincipalAuthTestFile.java";
    private static final String SERVLET =
            "src/test/files/rules/detection/auth/JakartaServletAuthTestFile.java";

    private final List<String> found = new ArrayList<>();

    AuthLibrarySelectionTest() {
        super(RuleSets.rulesOf(AuthDetectionRules.class));
    }

    @AfterEach
    void selectEveryRuleAgain() {
        LibrarySelections.reset();
    }

    @Test
    void runsTheRulesOfAListedLibrary() {
        scan("spring-security@6.3.3");
        assertThat(found)
                .containsExactly(
                        "SpringPrincipalAuthTestFile.java:5:spring-security@*",
                        "JakartaServletAuthTestFile.java:7:none");
    }

    @Test
    void skipsTheRulesOfALibraryNotListed() {
        scan("bcprov@1.81");
        assertThat(found).containsExactly("JakartaServletAuthTestFile.java:7:none");
    }

    @Test
    void runsThePlatformRulesOfAListedPlatform() {
        // a platform rule set without bounds holds every release of its platform
        scan("servlet@6.0");
        assertThat(found).containsExactly("JakartaServletAuthTestFile.java:7:none");
    }

    private void scan(@Nullable String libraries) {
        // a scan builds every Java rule set before it reads the selection
        RuleSets.rulesOf(JavaDetectionRules.class);
        LibrarySelections.set(LibrarySelection.parse(libraries));
        for (String file : List.of(SPRING, SERVLET)) {
            CheckVerifier.newVerifier()
                    .onFile(file)
                    .withChecks(this)
                    .withClassPath(AuthInterfaceJars.jars)
                    .verifyNoIssues();
        }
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
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        final ContextualEvidence evidence = (ContextualEvidence) nodes.get(0);
        final String file = evidence.getDetectionContext().filePath();
        found.add(
                file.substring(file.lastIndexOf('/') + 1)
                        + ":"
                        + evidence.getDetectionContext().lineNumber()
                        + ":"
                        + evidence.getDetectionContext()
                                .libraryRangeIfAny()
                                .map(LibraryRange::notation)
                                .orElse("none"));
    }
}
