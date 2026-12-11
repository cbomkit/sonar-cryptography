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
package com.ibm.plugin.rules.detection.crossfile;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.language.cxx.CxxTraceTarget;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.plugin.CxxAggregator;
import com.ibm.plugin.CxxVerifier;
import com.ibm.plugin.TestBase;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import javax.annotation.Nonnull;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

class CxxCrossFilePbkdf2LengthTest extends TestBase {
    private static final String FIXTURES = "rules/detection/crossfile/";
    private final List<INode> findings = new ArrayList<>();

    @ParameterizedTest
    @CsvSource({"Known,true", "Unknown,false"})
    void resolvesIntegerLengthFromDetachedCaller(String caller, boolean hasLength) {
        // Scan the caller first so the wrapper reads its argument from a detached snapshot.
        CxxVerifier.verifyFiles(
                List.of(
                        FIXTURES + "Pbkdf2" + caller + "LengthCaller.cc",
                        FIXTURES + "Pbkdf2LengthWrapper.cc"),
                this);
        assertThat(CxxAggregator.getLanguageSupport().callContextStats().detached()).isPositive();

        // Both calls produce a KDF. Only the caller with a known integer supplies a key length.
        var kdfs =
                findings.stream().filter(node -> node.asString().equals("PBKDF2-SHA-256")).toList();
        assertThat(kdfs).isNotEmpty();
        var lengths =
                kdfs.stream()
                        .map(node -> node.getChildren().get(KeyLength.class))
                        .filter(Objects::nonNull)
                        .map(INode::asString)
                        .toList();
        if (hasLength) {
            assertThat(lengths).containsOnly("256");
        } else {
            assertThat(lengths).isEmpty();
        }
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
                            detectionStore,
            @Nonnull List<INode> nodes) {
        findings.addAll(nodes);
    }
}
