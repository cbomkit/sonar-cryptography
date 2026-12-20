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
package com.ibm.engine.language.go;

import com.ibm.engine.detection.Finding;
import com.ibm.engine.language.ILanguageSupport;
import com.ibm.engine.language.go.tree.CompositeLiteralWithBlockTree;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.IDetectionRule;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import javax.annotation.Nonnull;
import org.sonar.go.symbols.Symbol;
import org.sonar.plugins.go.api.BlockTree;
import org.sonar.plugins.go.api.CompositeLiteralTree;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.checks.GoCheck;

/** Runs Go root rules on calls and struct literals in one block or package declaration list. */
public final class GoRootVisitor {
    private final List<IDetectionRule<Tree>> calls = new ArrayList<>();
    private final List<IDetectionRule<Tree>> constructors = new ArrayList<>();
    private final Set<String> structTypeNames = new HashSet<>();

    public GoRootVisitor(@Nonnull List<IDetectionRule<Tree>> rules) {
        for (var rule : rules) {
            var types = GoLanguageTranslation.constructorTypes(rule);
            if (types.isEmpty()) {
                calls.add(rule);
            } else {
                constructors.add(rule);
                types.forEach(
                        type -> structTypeNames.add(type.substring(type.lastIndexOf('.') + 1)));
            }
        }
    }

    public boolean hasConstructors() {
        return !constructors.isEmpty();
    }

    public void visit(
            @Nonnull Tree scope,
            @Nonnull GoScanContext context,
            @Nonnull ILanguageSupport<GoCheck, Tree, Symbol, GoScanContext> language,
            @Nonnull Consumer<Finding<GoCheck, Tree, Symbol, GoScanContext>> report) {
        var analysis = new Scope(context, language, report);
        // A call can see different field values from those present at the end of the block.
        // Run calls first so a standalone literal only fills in missing findings.
        if (scope instanceof BlockTree block && !calls.isEmpty()) {
            GoBaseMethodVisitor.visitBlock(block, call -> analysis.run(call, calls));
        }
        if (hasConstructors()) {
            GoBaseMethodVisitor.visitLiterals(
                    scope, structTypeNames, literal -> analysis.run(literal, constructors));
        }
    }

    private record StructSite(CompositeLiteralTree literal, IDetectionRule<Tree> rule) {
        /** Ignore changes to fields the rule does not read. */
        private List<Tree> snapshot(Map<String, Tree> fields) {
            if (!(rule instanceof DetectionRule<Tree> detection)) {
                return List.of();
            }
            return detection.parameters().stream()
                    .map(parameter -> fields.get(parameter.getParameterType()))
                    .toList();
        }
    }

    /** Each block gets its own findings, even when the visitor is reused across files. */
    private final class Scope {
        private final GoScanContext context;
        private final ILanguageSupport<GoCheck, Tree, Symbol, GoScanContext> language;
        private final Consumer<Finding<GoCheck, Tree, Symbol, GoScanContext>> report;
        private final Map<StructSite, Set<List<Tree>>> snapshots = new HashMap<>();

        private Scope(
                GoScanContext context,
                ILanguageSupport<GoCheck, Tree, Symbol, GoScanContext> language,
                Consumer<Finding<GoCheck, Tree, Symbol, GoScanContext>> report) {
            this.context = context;
            this.language = language;
            this.report = report;
        }

        private void run(Tree tree, List<IDetectionRule<Tree>> rules) {
            for (var rule : rules) {
                if (tree instanceof CompositeLiteralWithBlockTree literal
                        && snapshots.containsKey(
                                new StructSite(literal.compositeLiteralTree(), rule))) {
                    continue;
                }
                // Give each root its own detection store.
                var executive = language.createDetectionExecutive(tree, rule, context);
                executive.subscribe(this::reportOnce);
                executive.start();
            }
        }

        private void reportOnce(Finding<GoCheck, Tree, Symbol, GoScanContext> finding) {
            var rule = finding.detectionStore().getDetectionRule();
            if (constructors.contains(rule)
                    && finding.getMarkerTree() instanceof CompositeLiteralWithBlockTree literal) {
                var site = new StructSite(literal.compositeLiteralTree(), rule);
                var seen = snapshots.computeIfAbsent(site, ignored -> new HashSet<>());
                if (!seen.add(site.snapshot(literal.fields()))) {
                    return;
                }
            }
            report.accept(finding);
        }
    }
}
