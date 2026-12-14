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
package com.ibm.plugin;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.Finding;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.utils.DetectionStoreLogger;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.rules.CxxInventoryRule;
import com.ibm.plugin.rules.detection.CxxDetectionRules;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.BeforeEach;
import org.slf4j.event.Level;
import org.sonar.api.testfixtures.log.LogTesterJUnit5;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

public abstract class TestBase extends CxxInventoryRule {

    @Nonnull
    private final DetectionStoreLogger<
                    SquidCheck<Grammar>, AstNode, Symbol, SquidAstVisitorContext<Grammar>>
            detectionStoreLogger = new DetectionStoreLogger<>();

    private int findingId = 0;

    public TestBase(@Nonnull List<IDetectionRule<AstNode>> detectionRules) {
        super(detectionRules);
    }

    public TestBase() {
        super(RuleSets.rulesOf(CxxDetectionRules.class));
    }

    @BeforeEach
    public void resetState() {
        CxxAggregator.reset();
    }

    @BeforeEach
    public void debug() {
        LogTesterJUnit5 logTesterJUnit5 = new LogTesterJUnit5();
        logTesterJUnit5.setLevel(Level.DEBUG);
    }

    @Override
    public void update(
            @Nonnull
                    Finding<SquidCheck<Grammar>, AstNode, Symbol, SquidAstVisitorContext<Grammar>>
                            finding) {
        final DetectionStore<SquidCheck<Grammar>, AstNode, Symbol, SquidAstVisitorContext<Grammar>>
                detectionStore = finding.detectionStore();
        detectionStoreLogger.print(detectionStore);

        List<INode> nodes = cxxTranslationProcess.initiate(detectionStore);
        asserts(findingId, detectionStore, nodes);
        findingId++;
        // report
        this.report(finding.getMarkerTree(), nodes)
                .forEach(issue ->
                        finding.detectionStore()
                                .getScanContext()
                                .reportIssue(this, issue.tree(), issue.message()));
    }

    public abstract void asserts(
            int findingId,
            @Nonnull
                    DetectionStore<
                                    SquidCheck<Grammar>,
                                    AstNode,
                                    Symbol,
                                    SquidAstVisitorContext<Grammar>>
                            detectionStore,
            @Nonnull List<INode> nodes);
}
