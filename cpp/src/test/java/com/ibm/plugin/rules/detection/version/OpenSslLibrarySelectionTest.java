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
import com.ibm.engine.rule.version.LibraryRange;
import com.ibm.engine.rule.version.LibrarySelection;
import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.CxxVerifier;
import com.ibm.plugin.TestBase;
import com.ibm.rules.issue.Issue;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

/**
 * The digest and cipher rules run for the OpenSSL releases that have their functions: {@code
 * EVP_sha256} and {@code EVP_aes_256_gcm} since 1.1.0, {@code EVP_sha3_256} and {@code
 * EVP_aria_256_gcm} since 1.1.1, and {@code EVP_MD_fetch} and {@code EVP_CIPHER_fetch} since 3.0.
 */
class OpenSslLibrarySelectionTest extends TestBase {

    private static final String FILE = "rules/detection/version/OpenSslLibrarySelectionTestFile.c";

    private final List<String> found = new ArrayList<>();

    @AfterEach
    void selectEveryRuleAgain() {
        LibrarySelections.reset();
    }

    private static final List<String> SINCE_110 =
            List.of("4:openssl@[1.1.0,)", "10:openssl@[1.1.0,)");
    private static final List<String> SINCE_111 =
            List.of("5:openssl@[1.1.1,)", "11:openssl@[1.1.1,)");
    private static final List<String> SINCE_30 = List.of("6:openssl@[3.0,)", "12:openssl@[3.0,)");

    @Test
    void runsEveryRuleWithoutASelection() {
        CxxVerifier.verifyNoIssue(FILE, this);
        assertThat(found)
                .containsExactlyInAnyOrderElementsOf(concat(SINCE_110, SINCE_111, SINCE_30));
    }

    @Test
    void runsTheRulesOfOpenSsl30() {
        scan("openssl@3.0");
        assertThat(found)
                .containsExactlyInAnyOrderElementsOf(concat(SINCE_110, SINCE_111, SINCE_30));
    }

    @Test
    void skipsTheProviderApiForOpenSsl111() {
        scan("openssl@1.1.1");
        assertThat(found).containsExactlyInAnyOrderElementsOf(concat(SINCE_110, SINCE_111));
    }

    @Test
    void skipsTheFunctionsThat111AddedForOpenSsl110() {
        scan("openssl@1.1.0");
        assertThat(found).containsExactlyInAnyOrderElementsOf(SINCE_110);
    }

    @SafeVarargs
    @Nonnull
    private static List<String> concat(@Nonnull List<String>... lists) {
        return Stream.of(lists).flatMap(List::stream).toList();
    }

    private void scan(@Nonnull String libraries) {
        LibrarySelections.set(LibrarySelection.parse(libraries));
        CxxVerifier.verifyNoIssue(FILE, this);
    }

    @Nonnull
    @Override
    public List<Issue<AstNode>> report(
            @Nonnull AstNode markerTree, @Nonnull List<INode> translatedNodes) {
        return List.of();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull
                    DetectionStore<
                                    SquidCheck<Grammar>,
                                    AstNode,
                                    Symbol,
                                    SquidAstVisitorContext<Grammar>>
                            detectionStore,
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
