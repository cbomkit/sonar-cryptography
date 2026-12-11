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

import com.ibm.engine.callstack.CallContextStats;
import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.Finding;
import com.ibm.engine.language.cxx.CxxDetachedAstNode;
import com.ibm.engine.language.cxx.CxxTraceTarget;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.CxxAggregator;
import com.ibm.plugin.CxxVerifier;
import com.ibm.plugin.TestBase;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

/** Calls at identical positions in different files must each retain their cipher finding. */
class CxxCrossFileFindingLocationTest extends TestBase {
    private static final String FIXTURES = "rules/detection/crossfile/";
    private final List<String> findings = new ArrayList<>();
    private final List<String> reportingLocations = new ArrayList<>();
    private final List<String> detachedFiles = new ArrayList<>();

    @ParameterizedTest
    @CsvSource({"true,false", "true,true", "false,false", "false,true"})
    void preservesBothCallerFiles(boolean callersFirst, boolean reverseCallers) {
        // Use identical call positions and exercise live and detached callbacks in both file
        // orders.
        String first = FIXTURES + "CipherFetchFirstCaller.cc";
        String second = FIXTURES + "CipherFetchSecondCaller.cc";
        var files =
                new ArrayList<>(reverseCallers ? List.of(second, first) : List.of(first, second));
        files.add(callersFirst ? files.size() : 0, FIXTURES + "CipherFetchWrapper.cc");
        CxxVerifier.verifyFiles(files, this);

        // Each source file must contribute exactly its own cipher, including after AST release.
        assertThat(findings).containsExactlyInAnyOrder("AES-128-SIV", "AES-192-SIV");
        assertThat(reportingLocations)
                .containsExactlyInAnyOrder(
                        "AES-128-SIV:CipherFetchFirstCaller.cc:6",
                        "AES-192-SIV:CipherFetchSecondCaller.cc:6");
        CallContextStats stats = CxxAggregator.getLanguageSupport().callContextStats();
        assertThat(stats.detached()).isPositive();
        assertThat(stats.retainedWithTree()).isZero();
        if (callersFirst) {
            assertThat(detachedFiles).anyMatch(file -> file.endsWith("CipherFetchFirstCaller.cc"));
            assertThat(detachedFiles).anyMatch(file -> file.endsWith("CipherFetchSecondCaller.cc"));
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
        // The selected store supplies both the reporting file and its first local value's marker.
        final AstNode marker = new Finding<>(detectionStore).getMarkerTree();
        final var file = detectionStore.getScanContext().getInputFile().uri();
        nodes.forEach(node ->
                reportingLocations.add(
                        node.asString()
                                + ":"
                                + Path.of(file).getFileName()
                                + ":"
                                + marker.getTokenLine()));
        if (marker instanceof CxxDetachedAstNode) {
            assertThat(marker.getToken().getURI()).isEqualTo(file);
        }

        // Record both the reported ciphers and the original files of detached argument values.
        nodes.forEach(node -> findings.add(node.asString()));
        detectionStore.getDetectionValues().stream()
                .map(value -> value.getLocation())
                .filter(CxxDetachedAstNode.class::isInstance)
                .forEach(location -> detachedFiles.add(location.getToken().getURI().getPath()));
    }
}
