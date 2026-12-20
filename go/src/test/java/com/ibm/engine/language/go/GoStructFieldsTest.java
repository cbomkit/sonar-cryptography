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
import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.language.go.tree.CompositeLiteralWithBlockTree;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.Size;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.factory.IterationCountFactory;
import com.ibm.engine.model.factory.KeySizeFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.plugin.GoAggregator;
import com.ibm.plugin.rules.GoInventoryRule;
import java.util.List;
import java.util.StringJoiner;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.go.symbols.Symbol;
import org.sonar.go.testing.GoVerifier;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.checks.GoCheck;

class GoStructFieldsTest extends GoInventoryRule {
    private static final IDetectionRule<Tree> SETTINGS =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("Settings")
                    .forConstructor()
                    .withMethodParameter("Size")
                    .shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BIT))
                    .withMethodParameter("Rounds")
                    .shouldBeDetectedAs(new IterationCountFactory<>())
                    .buildForContext(new KeyContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> USE =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(MethodMatcher.ANY)
                    .forMethods("Use")
                    .shouldBeDetectedAs(new ValueActionFactory<>("Use"))
                    .withMethodParameter(MethodMatcher.ANY)
                    .addDependingDetectionRules(List.of(SETTINGS))
                    .buildForContext(new KeyContext())
                    .withoutDependingDetectionRules();

    GoStructFieldsTest() {
        super(List.of(USE));
    }

    @Test
    void resolvesOnlyDefiniteFieldsAtEachUse() {
        GoAggregator.reset();
        GoVerifier.verify("engine/StructFields.go", this);
    }

    @Test
    void followsOnlyTheDeclaredReceiverArgument() {
        GoAggregator.reset();
        var apply =
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectTypes(MethodMatcher.ANY)
                        .forMethods("Apply")
                        .withMethodParameter(MethodMatcher.ANY)
                        .withMethodParameter(MethodMatcher.ANY)
                        .asReceiver()
                        .withMethodParameter("int")
                        .shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BIT))
                        .buildForContext(new KeyContext())
                        .withoutDependingDetectionRules();
        var literal =
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectTypes("Options")
                        .forConstructor()
                        .shouldBeDetectedAs(new ValueActionFactory<>("Options"))
                        .withoutParameters()
                        .buildForContext(new KeyContext())
                        .withDependingDetectionRules(List.of(apply));
        var factory =
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectTypes(MethodMatcher.ANY)
                        .forMethods("Make")
                        .shouldBeDetectedAs(new ValueActionFactory<>("Options"))
                        .withoutParameters()
                        .buildForContext(new KeyContext())
                        .withDependingDetectionRules(List.of(apply));
        GoVerifier.verify(
                "engine/ReceiverArguments.go",
                new GoInventoryRule(List.of(literal, factory)) {
                    @Override
                    public void update(
                            @Nonnull Finding<GoCheck, Tree, Symbol, GoScanContext> finding) {
                        var store = finding.detectionStore();
                        var engine =
                                GoAggregator.getLanguageSupport()
                                        .createDetectionEngineInstance(store);
                        var expression = finding.getMarkerTree();
                        var origin =
                                engine.getAssignedSymbol(expression)
                                        .map(symbol ->
                                                engine.isInitForVariable(expression, symbol)
                                                        ? "assigned"
                                                        : "reassigned")
                                        .orElse("inline");
                        var sizes =
                                store
                                        .getChildrenForMethod()
                                        .getFirst()
                                        .getDetectionValues()
                                        .stream()
                                        .map(IValue::asString)
                                        .toList();
                        store.getScanContext().reportIssue(this, expression, origin + " " + sizes);
                    }
                });
    }

    @Test
    void oneRuleCanMatchBothCallsAndLiterals() {
        GoAggregator.reset();
        var rule =
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectTypes(MethodMatcher.ANY)
                        .forMethods(MethodMatcher.ANY)
                        .shouldBeDetectedAs(new ValueActionFactory<>("Match"))
                        .withAnyParameters()
                        .buildForContext(new KeyContext())
                        .withoutDependingDetectionRules();
        GoVerifier.verify(
                "engine/CallsAndLiterals.go",
                new GoInventoryRule(List.of(rule)) {
                    @Override
                    public void update(
                            @Nonnull Finding<GoCheck, Tree, Symbol, GoScanContext> finding) {
                        var tree = finding.getMarkerTree();
                        var kind =
                                tree instanceof CompositeLiteralWithBlockTree ? "literal" : "call";
                        finding.detectionStore().getScanContext().reportIssue(this, tree, kind);
                    }
                });
    }

    @Override
    public void update(@Nonnull Finding<GoCheck, Tree, Symbol, GoScanContext> finding) {
        var store = finding.detectionStore();
        var fields = new StringJoiner(", ").setEmptyValue("unknown");
        for (var child : store.getChildren()) {
            child.detectionValuesForEachParameter((index, values) -> {
                String field = index == 0 ? "Size" : "Rounds";
                values.forEach(value -> fields.add(field + "=" + value.asString()));
            });
        }
        store.getScanContext().reportIssue(this, finding.getMarkerTree(), fields.toString());
    }
}
