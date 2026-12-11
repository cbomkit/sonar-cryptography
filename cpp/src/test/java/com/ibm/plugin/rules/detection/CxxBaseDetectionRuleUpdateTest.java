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
package com.ibm.plugin.rules.detection;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.CxxAggregator;
import com.ibm.plugin.CxxVerifier;
import com.ibm.plugin.ExpectedFinding;
import com.ibm.plugin.rules.CxxInventoryRule;
import com.ibm.plugin.translation.reorganizer.CxxReorganizerRules;
import com.ibm.rules.InventoryRule;
import com.ibm.rules.issue.Issue;
import com.sonar.cxx.sslr.api.AstNode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Exercises the production finding callback, including results without an identified asset. */
class CxxBaseDetectionRuleUpdateTest {

    @TempDir Path directory;

    @AfterEach
    void resetSharedState() {
        CxxAggregator.reset();
    }

    @Test
    void updateTranslatesAndAggregatesEachFindingFromARealScan() {
        assertThat(CxxAggregator.getDetectedNodes()).isEmpty();

        CxxVerifier.verify(
                "rules/detection/openssl/mac/OpenSSLEvpMacTestFile.cc", new CxxInventoryRule());

        assertThat(CxxAggregator.getDetectedNodes()).isNotEmpty();
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void partialSizeReachesReportingAndInventory(boolean inventory) throws IOException {
        final RecordingRule rule =
                scan(
                        inventory,
                        """
                        void partial() {
                            EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
                            EVP_CIPHER_CTX_set_key_length(ctx, 16);
                        }
                        """);

        // A known size is forwarded without requiring an asset or inventing an algorithm.
        assertThat(rule.translations).containsExactly(List.of("KeyLength:128"));
        assertThat(rule.lines).containsExactly(3);
        assertThat(rule.issues).isEmpty();
        assertThat(CxxAggregator.getDetectedNodes())
                .extracting(ExpectedFinding::describe)
                .containsExactlyElementsOf(inventory ? List.of("KeyLength:128") : List.of());
    }

    @Test
    void unresolvedCipherStillForwardsTheKnownOperation() throws IOException {
        final RecordingRule rule =
                scan(
                        true,
                        """
                        void partial(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher) {
                            EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL);
                        }
                        """);

        // The engine knows the operation, and the base rule must not discard that fact.
        assertThat(rule.translations).containsExactly(List.of("Encrypt:ENCRYPT"));
        assertThat(rule.lines).containsExactly(2);
        assertThat(rule.issues).isEmpty();
        assertThat(CxxAggregator.getDetectedNodes())
                .extracting(ExpectedFinding::describe)
                .containsExactly("Encrypt:ENCRYPT");
    }

    @Test
    void knownAlgorithmStillAggregatesAndReportsAnIssue() throws IOException {
        final RecordingRule rule =
                scan(
                        true,
                        """
                        void digest() {
                            EVP_sha256();
                        }
                        """);

        // Fully identified algorithms use exactly the same callback as partial results.
        final String digest =
                "MessageDigest:SHA-256[BlockSize:512, Digest:DIGEST, DigestSize:256, Oid:2.16.840.1.101.3.4.2.1]";
        assertThat(rule.translations).containsExactly(List.of(digest));
        assertThat(rule.lines).containsExactly(2);
        assertThat(rule.issues).containsExactly("(MessageDigest) SHA-256");
        assertThat(CxxAggregator.getDetectedNodes())
                .extracting(ExpectedFinding::describe)
                .containsExactly(digest);
    }

    private RecordingRule scan(boolean inventory, String source) throws IOException {
        // Run the production callback through a real C++ scan, without TestBase's override.
        final Path file = directory.resolve("findings.cc");
        Files.writeString(file, source);
        final RecordingRule rule = new RecordingRule(inventory);
        CxxVerifier.verifyAbsoluteFiles(List.of(file), rule);
        return rule;
    }

    private static final class RecordingRule extends CxxBaseDetectionRule {
        private final List<List<String>> translations = new ArrayList<>();
        private final List<Integer> lines = new ArrayList<>();
        private final List<String> issues = new ArrayList<>();

        private RecordingRule(boolean inventory) {
            super(
                    inventory,
                    RuleSets.rulesOf(CxxDetectionRules.class),
                    CxxReorganizerRules.rules());
        }

        @Override
        @Nonnull
        public List<Issue<AstNode>> report(@Nonnull AstNode marker, @Nonnull List<INode> nodes) {
            // Observe every translation passed to rule reporting, including partial findings.
            translations.add(nodes.stream().map(ExpectedFinding::describe).toList());
            lines.add(marker.getTokenLine());

            // Keep normal inventory issue selection, which does not report a bare property as an
            // asset.
            final List<Issue<AstNode>> reported =
                    new InventoryRule<AstNode>().report(marker, nodes);
            reported.forEach(issue -> issues.add(issue.message()));
            return reported;
        }
    }

    /**
     * {@link CxxInventoryRule} is the only production subclass of {@link CxxBaseDetectionRule}
     * today, and it always overrides {@code report()}, so the base class's own default
     * implementation is never reached by any real rule. This minimal subclass leaves it
     * unoverridden to verify that default directly.
     */
    private static final class BareDetectionRule extends CxxBaseDetectionRule {
        BareDetectionRule() {
            super(false, List.of(), CxxReorganizerRules.rules());
        }
    }

    @Test
    void theDefaultReportImplementationReportsNoIssues() {
        BareDetectionRule rule = new BareDetectionRule();
        AstNode markerTree =
                new AstNode(new com.sonar.cxx.sslr.api.AstNodeType() {}, "marker", null);

        List<com.ibm.rules.issue.Issue<AstNode>> issues = rule.report(markerTree, List.<INode>of());

        assertThat(issues).isEmpty();
    }
}
