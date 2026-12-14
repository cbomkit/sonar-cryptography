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
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.MethodDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.version.LibrarySelection;
import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.TestBase;
import com.ibm.plugin.rules.detection.pycrypto.publickey.PythonCryptoDSA;
import com.ibm.plugin.rules.detection.pycrypto.publickey.PythonCryptoRSA;
import com.ibm.rules.issue.Issue;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

/** Check the API boundaries against real calls, including rules reached through arguments. */
class PyCryptodomeVersionRangeTest extends TestBase {
    @Nonnull private final List<String> findings = new ArrayList<>();

    @AfterEach
    void resetSelection() {
        LibrarySelections.reset();
    }

    @ParameterizedTest
    @CsvSource({
        "3.1, 3.2, BLAKE2b",
        "3.1, 3.2, ChaCha20",
        "3.2, 3.3, SHAKE128",
        "3.3, 3.4, ECDSA-SHA-512",
        "3.5.1, 3.6.0, SHA-512/256",
        "3.5.1, 3.6.0, SHA-512/224",
        "3.6.6, 3.7.0, ChaCha20-Poly1305",
        "3.6.6, 3.7.0, Poly1305",
        "3.10.4, 3.11.0, cSHAKE256",
        "3.11.0, 3.12.0, TupleHash128",
        "3.11.0, 3.12.0, KMAC128",
        "3.14.1, 3.15.0, EdDSA",
        "3.16.0, 3.17.0, SP800_108_CounterKDF"
    })
    void enablesTheCallAtItsFirstRelease(
            @Nonnull String earlier, @Nonnull String first, @Nonnull String algorithm) {
        scan(earlier);
        assertThat(findings)
                .containsOnlyOnce("SHA-512@*")
                .noneMatch(name -> name.startsWith(algorithm + "@"));
        scan(first);
        assertThat(findings).containsOnlyOnce("SHA-512@*", algorithm + "@[" + first + ",)");
    }

    @Test
    void selectsTheKeyAgreementAndItsRawKeyImportsIndependently() {
        scan("3.18.0");
        assertThat(findings)
                .noneMatch(name -> name.startsWith("ECDH@") || name.startsWith("x25519@"));
        scan("3.19.0");
        assertThat(findings).containsOnlyOnce("ECDH@[3.19.0,)");
        scan("3.20.0");
        assertThat(findings).containsOnlyOnce("ECDH@[3.19.0,)");
        scan("3.21.0");
        assertThat(findings).containsOnlyOnce("x25519@[3.19.0,)");
    }

    @ParameterizedTest
    @ValueSource(classes = {PythonCryptoRSA.class, PythonCryptoDSA.class})
    void selectsKeyConstructionBeforeTheNewImportAndPublicKeySpellings(
            @Nonnull Class<? extends DetectionRuleSet<Tree>> keyRules) {
        assertThat(methods(keyRules, "3.3")).containsExactlyInAnyOrder("construct", "generate");
        assertThat(methods(keyRules, "3.4"))
                .containsExactlyInAnyOrder("construct", "generate", "import_key");
        assertThat(methods(keyRules, "3.9.9")).doesNotContain("public_key");
        assertThat(methods(keyRules, "3.10.0"))
                .containsExactlyInAnyOrder("construct", "generate", "import_key", "public_key");
    }

    @Nonnull
    private static List<String> methods(
            @Nonnull Class<? extends DetectionRuleSet<Tree>> rules, @Nonnull String release) {
        return LibrarySelection.parse("pycryptodome@" + release)
                .select(RuleSets.rulesOf(rules))
                .stream()
                .map(rule ->
                        switch (rule) {
                            case DetectionRule<Tree> detection -> detection.matchers();
                            case MethodDetectionRule<Tree> method -> method.matchers();
                            default -> throw new AssertionError("Unexpected key rule: " + rule);
                        })
                .flatMap(matcher -> matcher.getMethodNamesSerializable().stream())
                .toList();
    }

    private void scan(@Nonnull String release) {
        findings.clear();
        LibrarySelections.set(LibrarySelection.parse("pycryptodome@" + release));
        PythonCheckVerifier.verifyNoIssue(
                "src/test/files/rules/detection/version/PyCryptodomeVersions.py", this);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore,
            @Nonnull List<INode> nodes) {
        for (INode node : nodes) {
            if (node instanceof ILocatedNode located) {
                findings.add(
                        node.asString()
                                + "@"
                                + located.getDetectionContext()
                                        .libraryRangeIfAny()
                                        .orElseThrow()
                                        .range());
            }
        }
    }

    @Nonnull
    @Override
    public List<Issue<Tree>> report(
            @Nonnull Tree markerTree, @Nonnull List<INode> translatedNodes) {
        return List.of();
    }
}
