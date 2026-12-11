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

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.Finding;
import com.ibm.engine.language.cxx.CxxScanContext;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.rule.RuleSets;
import com.ibm.plugin.CxxAggregator;
import com.ibm.plugin.CxxVerifier;
import com.ibm.plugin.ExpectedFinding;
import com.ibm.plugin.rules.detection.openssl.OpenSSLDetectionRules;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.AstNodeType;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.sonar.cxx.parser.CxxGrammarImpl;
import org.sonar.cxx.squidbridge.api.AstNodeTraversal;
import org.sonar.cxx.utils.CxxAstNodeHelper;

/**
 * Characterizes the findings emitted by the engine before C++ translates them and filters
 * translations without an asset. These boundaries are deliberately separate from the inventory
 * tests, so rule composition can be changed without hiding its effects in reporting.
 */
class CxxFindingCompositionTest {

    @TempDir Path directory;

    @AfterEach
    void resetState() {
        CxxAggregator.reset();
    }

    @Test
    void localContextContainsItsSettingsButBothEntryRulesAlsoEmitFindings() throws IOException {
        final List<Boundary> findings =
                scan(
                        """
                        void local() {
                            EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA_PSS, NULL);
                            EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md(ctx, EVP_sha256());
                        }
                        """);

        // Creation owns the contextual digest, while both independent entry rules still emit.
        assertThat(findings)
                .containsExactly(
                        new Boundary(
                                2,
                                "KeyContext{ValueAction:RSA-PSS}[KeyContext{}[DigestContext{ValueAction:SHA-256}]]",
                                List.of("MGF1")),
                        new Boundary(
                                3,
                                "SignatureContext{ValueAction:RSA-PSS}[DigestContext{ValueAction:SHA-256}]",
                                List.of("MGF1")),
                        new Boundary(3, "DigestContext{ValueAction:SHA-256}", List.of("plain")));
    }

    @Test
    void externalContextStillHasASchemeFindingWithItsContextualDigest() throws IOException {
        final List<Boundary> findings =
                scan(
                        """
                        void external(EVP_PKEY_CTX *ctx) {
                            EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md(ctx, EVP_sha384());
                        }
                        """);

        // The setter supplies RSA-PSS even when the context's creation is unavailable.
        assertThat(findings)
                .containsExactly(
                        new Boundary(
                                2,
                                "SignatureContext{ValueAction:RSA-PSS}[DigestContext{ValueAction:SHA-384}]",
                                List.of("MGF1")),
                        new Boundary(2, "DigestContext{ValueAction:SHA-384}", List.of("plain")));
    }

    @Test
    void oaepKeepsTheMessageDigestAndMaskDigestInDifferentContexts() throws IOException {
        final List<Boundary> findings =
                scan(
                        """
                        void oaep(unsigned char *to, int tlen, const unsigned char *from, int flen) {
                            RSA_padding_add_PKCS1_OAEP_mgf1(to, tlen, from, flen, NULL, 0, EVP_sha256(), EVP_sha1());
                        }
                        """);

        // The parent owns both roles, even though each getter is also a plain digest entry point.
        assertThat(findings)
                .containsExactly(
                        new Boundary(
                                2,
                                "CipherContext{ValueAction:RSA-OAEP-MGF1}[DigestContext{ValueAction:SHA-256}, DigestContext{ValueAction:SHA-1}]",
                                List.of("OAEP", "MGF1")),
                        new Boundary(2, "DigestContext{ValueAction:SHA-256}", List.of("plain")),
                        new Boundary(2, "DigestContext{ValueAction:SHA-1}", List.of("plain")));
    }

    @Test
    void settingsStayWithTheirOwnContext() throws IOException {
        final List<Boundary> findings =
                scan(
                        """
                        void two_contexts() {
                            EVP_PKEY_CTX *first = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
                            EVP_PKEY_CTX *second = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
                            EVP_PKEY_CTX_set_rsa_keygen_bits(first, 2048);
                            EVP_PKEY_CTX_set_rsa_keygen_bits(second, 4096);
                        }
                        """);

        // Following one context must not attach settings made on another context.
        assertThat(findings)
                .containsExactly(
                        new Boundary(
                                2,
                                "KeyContext{ValueAction:RSA}[KeyContext{KeySize:2048}]",
                                List.of()),
                        new Boundary(
                                3,
                                "KeyContext{ValueAction:RSA}[KeyContext{KeySize:4096}]",
                                List.of()));
    }

    @Test
    void unresolvedAlgorithmDoesNotStartFollowingContextSettings() throws IOException {
        final List<Boundary> findings =
                scan(
                        """
                        void unknown(const char *algorithm) {
                            EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm, NULL);
                            EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);
                        }
                        """);

        // No algorithm value reaches the store, so its dependent rules are not followed yet.
        assertThat(findings).isEmpty();
    }

    @Test
    void unresolvedAlgorithmWithoutSettingsEmitsNothing() throws IOException {
        final List<Boundary> findings =
                scan(
                        """
                        void unknown(const char *algorithm) {
                            EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm, NULL);
                        }
                        """);

        assertThat(findings).isEmpty();
    }

    @Test
    void emptyCipherParentGroupsKnownSettingsAtTheContextCreation() throws IOException {
        final List<Boundary> findings =
                scan(
                        """
                        void partial() {
                            EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
                            EVP_CIPHER_CTX_set_key_length(ctx, 16);
                        }
                        """);

        // The executive emits this partial finding before C++'s asset filter drops it.
        assertThat(findings)
                .containsExactly(
                        new Boundary(
                                2,
                                "CipherContext{}[AlgorithmParameterContext{KeySize:128}]",
                                List.of()));
    }

    @Test
    void emptyCipherParentWithoutSettingsEmitsNothing() throws IOException {
        final List<Boundary> findings =
                scan(
                        """
                        void empty() {
                            EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
                        }
                        """);

        assertThat(findings).isEmpty();
    }

    private List<Boundary> scan(String source) throws IOException {
        // Run a real parser and symbol resolver against a small, self-contained source file.
        final Path file = directory.resolve("composition.cc");
        Files.writeString(file, source);
        final EngineFindings check = new EngineFindings();
        CxxVerifier.verifyAbsoluteFiles(List.of(file), check);
        return check.findings;
    }

    private record Boundary(int line, String store, List<String> digestKinds) {
        private static Boundary of(Finding<?, AstNode, ?, ?> finding) {
            final List<String> kinds = new ArrayList<>();
            collectDigestKinds(finding.detectionStore(), kinds);
            return new Boundary(
                    finding.getMarkerTree().getTokenLine(),
                    ExpectedFinding.describe(finding.detectionStore()),
                    List.copyOf(kinds));
        }

        private static void collectDigestKinds(
                DetectionStore<?, AstNode, ?, ?> store, List<String> kinds) {
            // Empty stores are created for unmatched dependencies and have no digest to classify.
            if (store.getDetectionValueContext() instanceof DigestContext context
                    && !store.getDetectionValues().isEmpty()) {
                kinds.add(context.get("kind").orElse("plain"));
            }

            // Preserve child order so an OAEP digest cannot silently swap roles with MGF1.
            store.getChildren().forEach(child -> collectDigestKinds(child, kinds));
        }
    }

    private static final class EngineFindings extends CxxBaseDetectionRule {
        private final List<Boundary> findings = new ArrayList<>();

        private EngineFindings() {
            super(false, RuleSets.rulesOf(OpenSSLDetectionRules.class), List.of());
        }

        @Override
        public void leaveFile(@Nullable AstNode root) {
            // Capture the executive's output directly, before production translation and asset
            // filtering.
            try {
                if (root != null) {
                    AstNodeTraversal.traverse(
                            root,
                            new AstNodeType[] {CxxGrammarImpl.postfixExpression},
                            this::detect);
                }
            } finally {
                // Keep the same symbol and cross-file lifecycle as a production check.
                if (root != null) {
                    CxxSymbolExtensionRelease.leaveFile(getContext(), this, root);
                }
                CxxAggregator.getLanguageSupport().notifyLeaveFile(getContext().getInputFile());
            }
        }

        private void detect(@Nonnull AstNode call) {
            if (!CxxAstNodeHelper.isFunctionCall(call)) {
                return;
            }

            // Each entry rule has an independent executive, as in every language's base check.
            detectionRules.forEach(rule -> {
                final var executive =
                        CxxAggregator.getLanguageSupport()
                                .createDetectionExecutive(
                                        call, rule, new CxxScanContext(getContext()));
                executive.subscribe(finding -> findings.add(Boundary.of(finding)));
                executive.start();
            });
        }
    }
}
