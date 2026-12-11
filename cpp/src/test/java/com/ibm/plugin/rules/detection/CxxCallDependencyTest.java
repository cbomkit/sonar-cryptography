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
import com.ibm.engine.language.cxx.CxxLanguageTranslation;
import com.ibm.engine.language.cxx.CxxTraceTarget;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.plugin.CxxAggregator;
import com.ibm.plugin.CxxVerifier;
import com.ibm.plugin.rules.CxxInventoryRule;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

/** Root dependencies follow returned objects; argument dependencies follow the declared handles. */
class CxxCallDependencyTest {

    @TempDir Path directory;

    @AfterEach
    void resetState() {
        CxxAggregator.reset();
    }

    private static Stream<Arguments> legacyGenerators() {
        // Exercise both ways of consuming a status for every legacy generator with key
        // dependencies.
        return Stream.of(
                        new String[] {
                            "RSA",
                            "RSA_generate_key_ex(key, 2048, NULL, NULL)",
                            "RSA_sign(NID_sha256, NULL, 32, NULL, NULL, %s)"
                        },
                        new String[] {
                            "RSA",
                            "RSA_generate_multi_prime_key(key, 2048, 3, NULL, NULL)",
                            "RSA_sign(NID_sha256, NULL, 32, NULL, NULL, %s)"
                        },
                        new String[] {"DSA", "DSA_generate_key(key)", "DSA_do_sign(NULL, 32, %s)"},
                        new String[] {
                            "DH", "DH_generate_key(key)", "DH_compute_key(NULL, NULL, %s)"
                        },
                        new String[] {
                            "EC_KEY", "EC_KEY_generate_key(key)", "ECDSA_do_sign(NULL, 32, %s)"
                        })
                .flatMap(api ->
                        Stream.of(false, true)
                                .map(assigned -> Arguments.of(api[0], api[1], api[2], assigned)));
    }

    @ParameterizedTest
    @MethodSource("legacyGenerators")
    void legacyUsesFollowTheKeyArgument(
            String type, String generation, String operation, boolean assigned) throws IOException {
        final CapturedFindings check = new CapturedFindings();
        scan(
                """
                void sample(%s *key, %s *other) {
                    int status = 0;
                    %s%s;
                    %s;
                    %s;
                }
                """
                        .formatted(
                                type,
                                type,
                                assigned ? "status = " : "",
                                generation,
                                operation.formatted("key"),
                                operation.formatted("other")),
                check);

        // Only this key's operation belongs to its generation, even when the status is assigned.
        final var generationStore = check.atLine(3);
        assertThat(generationStore.getDetectionRule().nextDetectionRules()).isEmpty();
        assertThat(generationStore.getChildrenForParameterWithId(0)).isPresent();
        assertThat(valueLines(generationStore.getChildrenForParameterWithId(0).orElseThrow()))
                .contains(4)
                .doesNotContain(5);
    }

    private static Stream<Arguments> operationInitializers() {
        // All overloads share the builder, including initialization with additional arguments.
        return Stream.of(
                        "EVP_PKEY_sign_init(ctx)",
                        "EVP_PKEY_sign_init_ex(ctx, NULL)",
                        "EVP_PKEY_sign_init_ex2(ctx, NULL, NULL)",
                        "EVP_PKEY_verify_init(ctx)",
                        "EVP_PKEY_encrypt_init(ctx)",
                        "EVP_PKEY_decrypt_init(ctx)",
                        "EVP_PKEY_derive_init(ctx)",
                        "EVP_PKEY_encapsulate_init(ctx, NULL)",
                        "EVP_PKEY_decapsulate_init(ctx, NULL)")
                .flatMap(call ->
                        Stream.of(false, true).map(assigned -> Arguments.of(call, assigned)));
    }

    @ParameterizedTest
    @MethodSource("operationInitializers")
    void operationSettingsFollowTheContextArgument(String initialization, boolean assigned)
            throws IOException {
        final CapturedFindings check = new CapturedFindings();
        scan(
                """
                void sample(EVP_PKEY_CTX *other) {
                    EVP_PKEY *key = EVP_RSA_gen(2048);
                    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
                    int status = 0;
                    %s%s;
                    EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256());
                    EVP_PKEY_CTX_set_signature_md(other, EVP_sha384());
                }
                """
                        .formatted(assigned ? "status = " : "", initialization),
                check);

        // The context's settings belong below the operation, not its integer return value.
        final var operation =
                descendants(check.atLine(2))
                        .filter(store ->
                                store.getActionValue()
                                        .map(value -> value.getLocation().getTokenLine() == 5)
                                        .orElse(false))
                        .findFirst()
                        .orElseThrow();
        assertThat(operation.getChildrenForMethod()).isEmpty();
        assertThat(operation.getChildrenForParameterWithId(0)).isPresent();
        assertThat(valueLines(operation.getChildrenForParameterWithId(0).orElseThrow()))
                .contains(6)
                .doesNotContain(7);
    }

    @Test
    void discardedCopyDoesNotAcquireUsesOfItsInput() throws IOException {
        // Model a factory returning the same type as its input, so both calls are well typed.
        final IDetectionRule<AstNode> use =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("use_key")
                        .shouldBeDetectedAs(new ValueActionFactory<>("RSA"))
                        .withMethodParameter("*")
                        .buildForContext(new KeyContext())
                        .inBundle(() -> "OpenSSL")
                        .withoutDependingDetectionRules();
        final IDetectionRule<AstNode> copy =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("copy_key")
                        .shouldBeDetectedAs(new ValueActionFactory<>("RSA"))
                        .withMethodParameter("*")
                        .buildForContext(new KeyContext())
                        .inBundle(() -> "OpenSSL")
                        .withDependingDetectionRules(List.of(use));
        final CapturedFindings check = new CapturedFindings(List.of(copy));
        scan(
                """
                void sample(Key *original) {
                    copy_key(original);
                    use_key(original);
                    Key *copy = copy_key(original);
                    use_key(copy);
                }
                """,
                check);

        // A discarded result has no uses; an assigned result follows only its own symbol.
        assertThat(valueLines(check.atLine(2).getChildrenForMethod())).isEmpty();
        assertThat(valueLines(check.atLine(4).getChildrenForMethod())).containsExactly(5);
    }

    private void scan(String source, CapturedFindings check) throws IOException {
        final Path file = directory.resolve("dependencies.cc");
        Files.writeString(file, source);
        CxxVerifier.verifyAbsoluteFiles(List.of(file), check);
    }

    private static Stream<DetectionStore<?, AstNode, ?, ?>> descendants(
            DetectionStore<?, AstNode, ?, ?> store) {
        return Stream.concat(
                Stream.of(store),
                store.getChildren().stream().flatMap(CxxCallDependencyTest::descendants));
    }

    private static List<Integer> valueLines(
            List<? extends DetectionStore<?, AstNode, ?, ?>> stores) {
        return stores.stream()
                .flatMap(CxxCallDependencyTest::descendants)
                .flatMap(store -> store.getDetectionValues().stream())
                .map(value -> value.getLocation().getTokenLine())
                .distinct()
                .toList();
    }

    private static final class CapturedFindings extends CxxInventoryRule {
        private final List<Finding<?, AstNode, ?, ?>> findings = new ArrayList<>();

        private CapturedFindings() {
            super();
        }

        private CapturedFindings(List<IDetectionRule<AstNode>> rules) {
            super(rules);
        }

        @Override
        public void update(
                @Nonnull
                        Finding<
                                        SquidCheck<?>,
                                        AstNode,
                                        CxxTraceTarget,
                                        SquidAstVisitorContext<? extends Grammar>>
                                finding) {
            findings.add(finding);
            super.update(finding);
        }

        private DetectionStore<?, AstNode, ?, ?> atLine(int line) {
            final var matches =
                    findings.stream()
                            .filter(finding -> finding.getMarkerTree().getTokenLine() == line)
                            .toList();
            assertThat(matches).hasSize(1);
            return matches.getFirst().detectionStore();
        }
    }
}
