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
package com.ibm.plugin.rules.detection.openssl.evp;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.functionality.Digest;
import com.ibm.plugin.CxxVerifier;
import com.ibm.plugin.TestBase;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

/**
 * The digest functions, such as {@code EVP_sha256()}, and the lookups by name of {@code
 * EVP_get_digestbyname} and {@code EVP_Q_digest}. The fixture's comments fix the issues; this test
 * checks what is detected on each line and what it translates to.
 */
class OpenSslEvpDigestFunctionsTest extends TestBase {

    /** The line of each finding, with the detected value and the digest it translates to. */
    private static final Map<Integer, Expected> EXPECTED =
            Map.ofEntries(
                    action(4, "MD2", "MD2"),
                    action(5, "MD4", "MD4"),
                    action(6, "MD5", "MD5"),
                    action(7, "SHA1", "SHA-1"),
                    action(8, "SHA2-224", "SHA-224"),
                    action(9, "SHA2-256", "SHA-256"),
                    action(10, "SHA2-384", "SHA-384"),
                    action(11, "SHA2-512", "SHA-512"),
                    action(12, "RIPEMD-160", "RIPEMD-160"),
                    action(13, "WHIRLPOOL", "Whirlpool"),
                    action(14, "BLAKE2B-512", "BLAKE2b-512"),
                    action(15, "BLAKE2S-256", "BLAKE2s-256"),
                    action(19, "SHA2-512/224", "SHA-512/224"),
                    action(20, "SHA2-512/256", "SHA-512/256"),
                    action(21, "SHA3-224", "SHA3-224"),
                    action(22, "SHA3-256", "SHA3-256"),
                    action(23, "SHA3-384", "SHA3-384"),
                    action(24, "SHA3-512", "SHA3-512"),
                    xof(25, "SHAKE-128", "SHAKE128"),
                    xof(26, "SHAKE-256", "SHAKE256"),
                    action(27, "SM3", "SM3"),
                    action(32, "SHA2-256", "SHA-256"),
                    name(36, "SHA256", "SHA-256"),
                    name(38, "sha3-256", "SHA3-256"),
                    name(45, "SHA2-384", "SHA-384"));

    private final Map<Integer, Integer> findingsByLine = new HashMap<>();

    @Test
    void test() {
        CxxVerifier.verify("rules/detection/openssl/evp/OpenSslEvpDigestFunctionsTestFile.c", this);
    }

    @AfterEach
    void everyExpectedLineHasOneFinding() {
        assertThat(findingsByLine).containsOnlyKeys(EXPECTED.keySet());
        assertThat(findingsByLine.values()).containsOnly(1);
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
        final List<IValue<AstNode>> values = detectionStore.getDetectionValues();
        assertThat(values).hasSize(1);
        final IValue<AstNode> value = values.get(0);
        final int line = value.getLocation().getTokenLine();
        findingsByLine.merge(line, 1, Integer::sum);

        final Expected expected = EXPECTED.get(line);
        assertThat(expected).as("finding on line %d", line).isNotNull();

        // Detection: the digest a function names is the action; a looked-up name is a value.
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(DigestContext.class);
        assertThat(detectionStore.getChildren()).isEmpty();
        assertThat(value).isInstanceOf(expected.valueType());
        assertThat(value.asString()).isEqualTo(expected.detected());
        assertThat(detectionStore.getActionValue().isPresent())
                .isEqualTo(expected.valueType() == ValueAction.class);

        // Translation: one digest of the OpenSSL library, with its digest function.
        assertThat(nodes).hasSize(1);
        final INode digest = nodes.get(0);
        assertThat(digest.getKind()).isEqualTo(expected.kind());
        assertThat(digest.asString()).isEqualTo(expected.digest());
        assertThat(digest.getLibrary()).contains("openssl");
        assertThat(digest.getChildren().get(Digest.class)).isNotNull();
    }

    @Nonnull
    private static Map.Entry<Integer, Expected> action(
            int line, @Nonnull String detected, @Nonnull String digest) {
        return Map.entry(
                line, new Expected(ValueAction.class, detected, MessageDigest.class, digest));
    }

    /** SHAKE is an extendable-output function, a kind of message digest. */
    @Nonnull
    private static Map.Entry<Integer, Expected> xof(
            int line, @Nonnull String detected, @Nonnull String digest) {
        return Map.entry(
                line,
                new Expected(ValueAction.class, detected, ExtendableOutputFunction.class, digest));
    }

    @Nonnull
    private static Map.Entry<Integer, Expected> name(
            int line, @Nonnull String detected, @Nonnull String digest) {
        return Map.entry(
                line, new Expected(Algorithm.class, detected, MessageDigest.class, digest));
    }

    private record Expected(
            @Nonnull Class<?> valueType,
            @Nonnull String detected,
            @Nonnull Class<? extends INode> kind,
            @Nonnull String digest) {}
}
