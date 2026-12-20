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
import com.ibm.engine.language.go.GoBaseMethodVisitor;
import com.ibm.engine.language.go.GoLanguageTranslation;
import com.ibm.engine.language.go.GoScanContext;
import com.ibm.engine.language.go.tree.CompositeLiteralWithBlockTree;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.reorganizer.IReorganizerRule;
import com.ibm.plugin.GoAggregator;
import com.ibm.plugin.translation.GoTranslationProcess;
import com.ibm.plugin.translation.reorganizer.GoReorganizerRules;
import com.ibm.rules.IReportableDetectionRule;
import com.ibm.rules.issue.Issue;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiConsumer;
import javax.annotation.Nonnull;
import org.sonar.go.symbols.Symbol;
import org.sonar.plugins.go.api.BlockTree;
import org.sonar.plugins.go.api.CompositeLiteralTree;
import org.sonar.plugins.go.api.TopLevelTree;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.checks.CheckContext;
import org.sonar.plugins.go.api.checks.GoCheck;
import org.sonar.plugins.go.api.checks.InitContext;

/**
 * Base detection rule for Go cryptographic patterns. Uses the Go registration-based pattern via
 * GoCheck.initialize(InitContext) to register handlers for function invocations and struct
 * literals.
 */
public abstract class GoBaseDetectionRule implements GoCheck, IReportableDetectionRule<Tree> {

    private final boolean isInventory;
    @Nonnull protected final GoTranslationProcess goTranslationProcess;
    @Nonnull protected final List<IDetectionRule<Tree>> detectionRules;

    protected GoBaseDetectionRule() {
        this.isInventory = false;
        this.detectionRules = RuleSets.rulesOf(GoDetectionRules.class);
        this.goTranslationProcess = new GoTranslationProcess(GoReorganizerRules.rules());
    }

    protected GoBaseDetectionRule(
            final boolean isInventory,
            @Nonnull List<IDetectionRule<Tree>> detectionRules,
            @Nonnull List<IReorganizerRule> reorganizerRules) {
        this.isInventory = isInventory;
        this.detectionRules = detectionRules;
        this.goTranslationProcess = new GoTranslationProcess(reorganizerRules);
    }

    @Override
    public void initialize(@Nonnull InitContext init) {
        List<IDetectionRule<Tree>> calls = new ArrayList<>();
        List<IDetectionRule<Tree>> constructors = new ArrayList<>();
        Set<String> typeNames = new HashSet<>();
        for (var rule : detectionRules) {
            var types = GoLanguageTranslation.constructorTypes(rule);
            if (types.isEmpty()) {
                calls.add(rule);
            } else {
                constructors.add(rule);
                types.forEach(type -> typeNames.add(type.substring(type.lastIndexOf('.') + 1)));
            }
        }

        BiConsumer<CheckContext, Tree> analyzeScope =
                (ctx, tree) -> {
                    var scope = new Scope(ctx);
                    if (tree instanceof BlockTree block) {
                        GoBaseMethodVisitor.visitBlock(block, call -> scope.analyze(call, calls));
                    }
                    if (!constructors.isEmpty()) {
                        GoBaseMethodVisitor.visitLiterals(
                                tree, typeNames, literal -> scope.analyze(literal, constructors));
                    }
                };
        init.register(BlockTree.class, analyzeScope::accept);
        if (!constructors.isEmpty()) {
            init.register(TopLevelTree.class, analyzeScope::accept);
        }
    }

    private record StructSite(CompositeLiteralTree literal, IDetectionRule<Tree> rule) {}

    /** A use-site snapshot takes precedence over the same literal's final fields. */
    private final class Scope {
        private final GoScanContext context;
        private final Map<StructSite, Set<List<Tree>>> consumed = new HashMap<>();

        private Scope(CheckContext ctx) {
            context = new GoScanContext(ctx, projectDirectory());
        }

        private void analyze(Tree tree, List<IDetectionRule<Tree>> rules) {
            for (var rule : rules) {
                if (tree instanceof CompositeLiteralWithBlockTree literal
                        && consumed.containsKey(
                                new StructSite(literal.compositeLiteralTree(), rule))) {
                    continue;
                }
                // Two calls to the same factory must not share a root store.
                var executive =
                        GoAggregator.getLanguageSupport()
                                .createDetectionExecutive(tree, rule, context);
                executive.subscribe(this::report);
                executive.start();
            }
        }

        private void report(Finding<GoCheck, Tree, Symbol, GoScanContext> finding) {
            if (finding.getMarkerTree() instanceof CompositeLiteralWithBlockTree argument) {
                var rule = finding.detectionStore().getDetectionRule();
                var site = new StructSite(argument.compositeLiteralTree(), rule);
                // Repeated uses only add evidence when a field the rule reads has changed.
                List<Tree> fields =
                        rule instanceof DetectionRule<Tree> detection
                                ? detection.parameters().stream()
                                        .map(parameter ->
                                                argument.fields().get(parameter.getParameterType()))
                                        .toList()
                                : List.of();
                if (!consumed.computeIfAbsent(site, ignored -> new HashSet<>()).add(fields)) {
                    return;
                }
            }
            update(finding);
        }
    }

    /**
     * Updates the output file with the translated nodes resulting from a finding.
     *
     * @param finding A finding containing detection store information.
     */
    public void update(@Nonnull Finding<GoCheck, Tree, Symbol, GoScanContext> finding) {
        List<INode> nodes = goTranslationProcess.initiate(finding.detectionStore());
        if (isInventory) {
            GoAggregator.addNodes(nodes);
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
    public List<Issue<Tree>> report(
            @Nonnull Tree markerTree, @Nonnull List<INode> translatedNodes) {
        // override by higher level rule, to report an issue
        return Collections.emptyList();
    }
}
