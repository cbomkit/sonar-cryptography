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
package com.ibm.plugin.rules.detection.openssl.cipher;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.language.cxx.CxxDetachedAstNode;
import com.ibm.engine.language.cxx.CxxTraceTarget;
import com.ibm.engine.model.AlgorithmParameter;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.OperationMode;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.plugin.CxxAggregator;
import com.ibm.plugin.CxxVerifier;
import com.ibm.plugin.TestBase;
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
import org.junit.jupiter.params.provider.ValueSource;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

/** Numeric flags retain their values and locations until OpenSSL translation interprets them. */
class OpenSSLCipherFlagsTest {

    @TempDir Path directory;

    @AfterEach
    void resetState() {
        CxxAggregator.reset();
    }

    private static Stream<Arguments> flags() {
        return Stream.of(
                Arguments.of(false, 1, List.of("ENCRYPT")),
                Arguments.of(false, 0, List.of("DECRYPT")),
                Arguments.of(false, -1, List.of()),
                Arguments.of(false, 2, List.of()),
                Arguments.of(true, 1, List.of("PKCS7")),
                Arguments.of(true, 0, List.of()),
                Arguments.of(true, 2, List.of("PKCS7")),
                Arguments.of(true, -1, List.of("PKCS7")),
                Arguments.of(true, 0x80000000L, List.of("PKCS7")),
                Arguments.of(true, 0xffffffffL, List.of("PKCS7")));
    }

    @ParameterizedTest
    @MethodSource("flags")
    void translatesDirectFlags(boolean padding, long flag, List<String> expected)
            throws IOException {
        final Path source = directory.resolve("direct.cc");
        Files.writeString(
                source,
                "void direct(EVP_CIPHER_CTX *ctx) {\n    "
                        + call(padding, Long.toString(flag))
                        + ";\n}\n");
        final CapturedFlags check = new CapturedFlags(padding);
        CxxVerifier.verifyAbsoluteFiles(List.of(source), check);

        // The raw value carries the argument location, even when translation returns no node.
        assertFlag(check, padding, flag, expected, source, 2);
    }

    @ParameterizedTest
    @MethodSource("flags")
    void resolvesFlagsThroughCrossFileWrappers(boolean padding, long flag, List<String> expected)
            throws IOException {
        // Scan the caller first so resolution must use its detached argument snapshot.
        final Path caller = directory.resolve("caller.cc");
        final Path wrapper = directory.resolve("wrapper.cc");
        Files.writeString(
                caller,
                "void caller(EVP_CIPHER_CTX *ctx) {\n    configure(ctx, " + flag + ");\n}\n");
        Files.writeString(
                wrapper,
                "void configure(EVP_CIPHER_CTX *ctx, "
                        + (padding ? "unsigned int" : "int")
                        + " flag) {\n    "
                        + call(padding, "flag")
                        + ";\n}\n");
        final CapturedFlags check = new CapturedFlags(padding);
        CxxVerifier.verifyAbsoluteFiles(List.of(caller, wrapper), check);

        // Both the resolved number and its translated node belong to the originating caller.
        assertFlag(check, padding, flag, expected, caller, 2);
        assertThat(CxxAggregator.getLanguageSupport().callContextStats().retainedWithTree())
                .isZero();
    }

    @Test
    void minusOneDoesNotReplaceAnEarlierOperation() throws IOException {
        // Both initializations operate on the same tracked context; the second retains its mode.
        final Path source = directory.resolve("retain.cc");
        Files.writeString(
                source,
                """
                void direct() {
                    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
                    EVP_CipherInit(ctx, EVP_aes_128_cbc(), NULL, NULL, 1);
                    EVP_CipherInit(ctx, NULL, NULL, NULL, -1);
                }
                """);
        final CapturedFlags check =
                new CapturedFlags(RuleSets.rulesOf(OpenSSLEvpCipherContext.class));
        CxxVerifier.verifyAbsoluteFiles(List.of(source), check);

        // Translation keeps encryption on the known cipher and adds no decryption operation.
        assertThat(check.nodes).hasSize(1);
        final INode cipher = check.nodes.getFirst();
        assertThat(cipher.asString()).isEqualTo("AES-128-CBC");
        assertThat(cipher.hasChildOfType(Encrypt.class)).isPresent();
        assertThat(cipher.hasChildOfType(Decrypt.class)).isEmpty();
        assertThat(check.values).extracting(IValue::asString).containsExactly("1", "-1");
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void unresolvedFlagsDoNotInventSettings(boolean padding) throws IOException {
        final Path source = directory.resolve("unknown.cc");
        Files.writeString(
                source,
                "void direct(EVP_CIPHER_CTX *ctx) { " + call(padding, "UNKNOWN_FLAG") + "; }");
        final CapturedFlags check = new CapturedFlags(padding);
        CxxVerifier.verifyAbsoluteFiles(List.of(source), check);
        assertThat(check.nodes).isEmpty();
    }

    private static String call(boolean padding, String flag) {
        return padding
                ? "EVP_CIPHER_CTX_set_padding(ctx, " + flag + ")"
                : "EVP_CipherInit(ctx, NULL, NULL, NULL, " + flag + ")";
    }

    private static void assertFlag(
            CapturedFlags check,
            boolean padding,
            long flag,
            List<String> expected,
            Path source,
            int line) {
        // Detection records the original number instead of an OpenSSL action or padding name.
        assertThat(check.values).hasSize(1);
        final IValue<AstNode> value = check.values.getFirst();
        assertThat(value).isInstanceOf(padding ? AlgorithmParameter.class : OperationMode.class);
        assertThat(value.asString()).isEqualTo(Long.toString(flag));
        if (value.getLocation() instanceof CxxDetachedAstNode) {
            assertThat(value.getLocation().getToken().getURI()).isEqualTo(source.toUri());
        }
        assertThat(value.getLocation().getTokenLine()).isEqualTo(line);

        // Translation interprets only the resolved flag and keeps the caller's location.
        assertThat(check.nodes).extracting(INode::asString).containsExactlyElementsOf(expected);
        assertThat(check.reportingFiles).containsExactly(source.toUri().toString());
    }

    private static final class CapturedFlags extends TestBase {
        private final List<IValue<AstNode>> values = new ArrayList<>();
        private final List<INode> nodes = new ArrayList<>();
        private final List<String> reportingFiles = new ArrayList<>();

        private CapturedFlags(boolean padding) {
            this(
                    padding
                            ? RuleSets.rulesOf(OpenSSLEvpCipherParameters.class)
                            : RuleSets.rulesOf(OpenSSLEvpCipherInit.class));
        }

        private CapturedFlags(List<IDetectionRule<AstNode>> rules) {
            super(rules);
        }

        @Override
        public void asserts(
                int findingId,
                @Nonnull
                        DetectionStore<
                                        SquidCheck<?>,
                                        AstNode,
                                        CxxTraceTarget,
                                        SquidAstVisitorContext<? extends Grammar>>
                                store,
                @Nonnull List<INode> translated) {
            values.addAll(store.getDetectionValues());
            nodes.addAll(translated);
            reportingFiles.add(store.getScanContext().getInputFile().uri().toString());
        }
    }
}
