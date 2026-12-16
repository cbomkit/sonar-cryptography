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
package com.ibm.plugin.rules.detection;

import com.ibm.engine.detection.Finding;
import com.ibm.engine.executive.DetectionExecutive;
import com.ibm.engine.language.cxx.CxxScanContext;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.reorganizer.IReorganizerRule;
import com.ibm.plugin.CxxAggregator;
import com.ibm.plugin.translation.CxxTranslationProcess;
import com.ibm.plugin.translation.reorganizer.CxxReorganizerRules;
import com.ibm.rules.IReportableDetectionRule;
import com.ibm.rules.issue.Issue;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.AstNodeType;
import com.sonar.cxx.sslr.api.Grammar;
import java.util.Collections;
import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.sonar.cxx.parser.CxxGrammarImpl;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.api.AstNodeTraversal;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.squidbridge.checks.SquidCheck;
import org.sonar.cxx.utils.CxxAstNodeHelper;

public abstract class CxxBaseDetectionRule extends SquidCheck<Grammar>
        implements IReportableDetectionRule<AstNode> {

    private static final Logger LOGGER = LoggerFactory.getLogger(CxxBaseDetectionRule.class);

    private static final AstNodeType[] CALLS = {CxxGrammarImpl.postfixExpression};

    private final boolean isInventory;
    @Nonnull protected final CxxTranslationProcess cxxTranslationProcess;
    @Nonnull protected final List<IDetectionRule<AstNode>> detectionRules;

    protected CxxBaseDetectionRule() {
        this.isInventory = false;
        this.detectionRules = RuleSets.rulesOf(CxxDetectionRules.class);
        this.cxxTranslationProcess = new CxxTranslationProcess(CxxReorganizerRules.rules());
    }

    protected CxxBaseDetectionRule(
            final boolean isInventory,
            @Nonnull List<IDetectionRule<AstNode>> detectionRules,
            @Nonnull List<IReorganizerRule> reorganizerRules) {
        this.isInventory = isInventory;
        this.detectionRules = detectionRules;
        this.cxxTranslationProcess = new CxxTranslationProcess(reorganizerRules);
    }

    /**
     * Applies the detection rules to every function call of the file. They run once sonar-cxx has
     * walked the whole file: it resolves the symbols of a file during that walk, so the symbols of
     * a call's arguments, and the assignments of their variables later in the file, are known only
     * then.
     *
     * @param astNode the file's syntax tree, or {@code null} if the file could not be parsed
     */
    @Override
    public void leaveFile(@Nullable AstNode astNode) {
        if (astNode != null) {
            AstNodeTraversal.traverse(astNode, CALLS, this::detect);
        }
    }

    private void detect(@Nonnull AstNode node) {
        if (!CxxAstNodeHelper.isFunctionCall(node)) {
            return;
        }
        try {
            detectCall(node);
        } catch (RuntimeException e) {
            // sonar-cxx stops the analysis of every file on an exception, so it is not passed on
            LOGGER.error(
                    "Unable to detect cryptographic assets at '{}:{}'",
                    getContext().getInputFile(),
                    node.getTokenLine(),
                    e);
        }
    }

    private void detectCall(@Nonnull AstNode node) {
        // Share the scan context across the rules for this call.
        final CxxScanContext scanContext = new CxxScanContext(getContext(), projectDirectory());
        detectionRules.forEach(rule -> {
            // Give each rule its own detection store.
            DetectionExecutive<
                            SquidCheck<Grammar>, AstNode, Symbol, SquidAstVisitorContext<Grammar>>
                    detectionExecutive =
                            CxxAggregator.getLanguageSupport()
                                    .createDetectionExecutive(node, rule, scanContext);

            // Attach the finding callback before starting the rule.
            detectionExecutive.subscribe(this::update);
            detectionExecutive.start();
        });
    }

    /**
     * Updates the output file with the translated nodes resulting from a finding.
     *
     * @param finding A finding containing detection store information.
     */
    public void update(
            @Nonnull
                    Finding<SquidCheck<Grammar>, AstNode, Symbol, SquidAstVisitorContext<Grammar>>
                            finding) {
        List<INode> nodes = cxxTranslationProcess.initiate(finding.detectionStore());
        if (isInventory) {
            CxxAggregator.addNodes(nodes);
        }
        // report
        this.report(finding.getMarkerTree(), nodes)
                .forEach(issue ->
                        finding.detectionStore()
                                .getScanContext()
                                .reportIssue(this, issue.tree(), issue.message()));
    }

    @Override
    @Nonnull
    public List<Issue<AstNode>> report(
            @Nonnull AstNode markerTree, @Nonnull List<INode> translatedNodes) {
        // override by higher level rule, to report an issue
        return Collections.emptyList();
    }
}
