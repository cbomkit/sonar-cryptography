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

import com.ibm.engine.detection.Finding;
import com.ibm.engine.executive.DetectionExecutive;
import com.ibm.engine.language.cxx.CxxConstructorCalls;
import com.ibm.engine.language.cxx.CxxScanContext;
import com.ibm.engine.language.cxx.CxxTraceTarget;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.model.IAsset;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.collections.IAssetCollection;
import com.ibm.mapper.reorganizer.IReorganizerRule;
import com.ibm.plugin.CxxAggregator;
import com.ibm.plugin.translation.CxxTranslationProcess;
import com.ibm.plugin.translation.reorganizer.CxxReorganizerRules;
import com.ibm.rules.IReportableDetectionRule;
import com.ibm.rules.issue.Issue;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.AstNodeType;
import com.sonar.cxx.sslr.api.Grammar;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.sonar.cxx.parser.CxxGrammarImpl;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.api.AstNodeSymbolExtension;
import org.sonar.cxx.squidbridge.api.AstNodeTraversal;
import org.sonar.cxx.squidbridge.api.AstNodeTypeExtension;
import org.sonar.cxx.squidbridge.checks.SquidCheck;
import org.sonar.cxx.utils.CxxAstNodeHelper;

/**
 * Base class for C++ cryptography detection rules.
 *
 * <p>This class extends {@link SquidCheck} to integrate with the sonar-cxx analysis framework and
 * implements the observer pattern to receive detection findings from the engine.
 *
 * <p>The detection flow works as follows:
 *
 * <ol>
 *   <li>sonar-cxx finishes its shared node-by-node walk of the file (symbol resolution included)
 *       and calls {@link #leaveFile(AstNode)}
 *   <li>We traverse the AST looking for function calls and constructor invocations
 *   <li>For each relevant node, we create a {@link DetectionExecutive} and start detection
 *   <li>After all calls in the file are recorded, each emitted finding is translated and enriched
 *   <li>Findings describing cryptographic assets are optionally reported
 * </ol>
 */
public abstract class CxxBaseDetectionRule extends SquidCheck<Grammar>
        implements IReportableDetectionRule<AstNode> {

    private static final Logger LOGGER = LoggerFactory.getLogger(CxxBaseDetectionRule.class);

    /** Node types to detect: function calls, new expressions, and enum specifiers. */
    private static final AstNodeType[] DETECTION_NODE_TYPES = {
        CxxGrammarImpl.postfixExpression,
        CxxGrammarImpl.newExpression,
        CxxGrammarImpl.initDeclarator,
        CxxGrammarImpl.enumSpecifier
    };

    private final boolean isInventory;
    @Nonnull protected final CxxTranslationProcess cxxTranslationProcess;
    @Nonnull protected final List<IDetectionRule<AstNode>> detectionRules;

    /** Wait for later calls in this file to supply values to already registered hooks. */
    @Nonnull
    private final List<
                    Finding<
                            SquidCheck<?>,
                            AstNode,
                            CxxTraceTarget,
                            SquidAstVisitorContext<? extends Grammar>>>
            fileFindings = new ArrayList<>();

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

    @Override
    public void init() {
        CxxSymbolExtensionRelease.register(getContext(), this);
    }

    @Override
    public void destroy() {
        CxxSymbolExtensionRelease.unregister(getContext(), this);
    }

    /**
     * Called when a file finishes analysis. Traverses the AST to find detection targets.
     *
     * <p>{@code leaveFile} runs after sonar-cxx's shared node-by-node walk of the file, over every
     * registered visitor - including {@code CxxSymbolResolverVisitor}, which populates {@link
     * AstNodeSymbolExtension}/{@link AstNodeTypeExtension} during that walk - so symbol resolution
     * for the whole file is already complete by the time this runs. The file's symbol and type
     * entries are removed by {@link CxxSymbolExtensionRelease} once every rule of the scan has left
     * the file.
     *
     * <p>Each entry rule reports independently, as in the other language integrations. A call
     * detected on its own may also appear as a child of another finding.
     *
     * @param astNode the root AST node of the file that finished analysis, or {@code null} on a
     *     parse error
     */
    @Override
    public void leaveFile(@Nullable AstNode astNode) {
        try {
            if (astNode != null) {
                // Record every call before translating stores that hooks can still update.
                fileFindings.clear();
                AstNodeTraversal.traverse(astNode, DETECTION_NODE_TYPES, this::processNode);

                // Report every emitted finding independently, preserving its completed contents.
                final var findings = List.copyOf(fileFindings);
                fileFindings.clear();
                findings.forEach(this::translateFinding);
            }
        } catch (RuntimeException e) {
            // the other files of the scan are analyzed regardless, as sonar-java and the Go
            // sensor do for a file whose analysis fails
            LOGGER.error(
                    "Unable to detect cryptographic assets in file '{}'",
                    getContext().getInputFile(),
                    e);
        } finally {
            fileFindings.clear();
            if (astNode != null) {
                CxxSymbolExtensionRelease.leaveFile(getContext(), this, astNode);
            }
            CxxAggregator.getLanguageSupport().notifyLeaveFile(getContext().getInputFile());
        }
    }

    /** Translates each emitted finding without comparing it with other entry rules' findings. */
    private void translateFinding(
            @Nonnull
                    Finding<
                                    SquidCheck<?>,
                                    AstNode,
                                    CxxTraceTarget,
                                    SquidAstVisitorContext<? extends Grammar>>
                            finding) {
        final List<INode> nodes = cxxTranslationProcess.initiate(finding.detectionStore());

        // Partial values without an algorithm still follow the existing inventory policy.
        if (describesAnAsset(nodes)) {
            onFinding(finding, nodes);
        }
    }

    /**
     * Processes a single AST node for potential cryptographic detection.
     *
     * @param node The AST node to process
     */
    private void processNode(@Nonnull AstNode node) {
        // Only process actual function calls and constructor calls, not all postfix expressions
        // and declarations
        if (node.is(CxxGrammarImpl.postfixExpression, CxxGrammarImpl.initDeclarator)) {
            if (!CxxAstNodeHelper.isFunctionCall(node)
                    && !CxxConstructorCalls.isConstructorCall(node)) {
                return;
            }
        }

        // Let the shared executive determine the findings for each entry rule.
        detectionRules.forEach(rule -> {
            DetectionExecutive<
                            SquidCheck<?>,
                            AstNode,
                            CxxTraceTarget,
                            SquidAstVisitorContext<? extends Grammar>>
                    detectionExecutive =
                            CxxAggregator.getLanguageSupport()
                                    .createDetectionExecutive(
                                            node, rule, new CxxScanContext(this.getContext()));
            detectionExecutive.subscribe(fileFindings::add);
            detectionExecutive.start();
        });
    }

    /** Whether the translated nodes hold an asset (an algorithm, key, protocol or cipher suite). */
    private static boolean describesAnAsset(@Nonnull List<INode> nodes) {
        return nodes.stream()
                .anyMatch(node ->
                        node instanceof IAsset
                                || node instanceof IAssetCollection<?>
                                || describesAnAsset(List.copyOf(node.getChildren().values())));
    }

    /**
     * Handles a finding: adds its translation to the inventory and reports its issues.
     *
     * @param finding A finding containing detection store information.
     * @param nodes The translation of the finding.
     */
    protected void onFinding(
            @Nonnull
                    Finding<
                                    SquidCheck<?>,
                                    AstNode,
                                    CxxTraceTarget,
                                    SquidAstVisitorContext<? extends Grammar>>
                            finding,
            @Nonnull List<INode> nodes) {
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
