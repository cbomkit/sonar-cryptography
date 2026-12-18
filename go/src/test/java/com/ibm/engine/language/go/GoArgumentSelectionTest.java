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
package com.ibm.engine.language.go;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.Finding;
import com.ibm.engine.detection.MethodMatcher;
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
import java.util.Optional;
import java.util.StringJoiner;
import java.util.function.Function;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.go.symbols.Symbol;
import org.sonar.go.testing.GoVerifier;
import org.sonar.go.utils.ExpressionUtils;
import org.sonar.plugins.go.api.FunctionInvocationTree;
import org.sonar.plugins.go.api.IdentifierTree;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.checks.GoCheck;

/** A Go rule can choose which part of its argument supplies a dependency. */
class GoArgumentSelectionTest extends GoInventoryRule {
    /** Selects the second argument of a call to {@code named}, and nothing otherwise. */
    private static final Function<Tree, Optional<Tree>> SETTINGS_OF_NAMED =
            argument ->
                    ExpressionUtils.skipParentheses(argument) instanceof FunctionInvocationTree call
                                    && call.memberSelect() instanceof IdentifierTree function
                                    && "named".equals(function.name())
                                    && call.arguments().size() == 2
                            ? Optional.of(call.arguments().get(1))
                            : Optional.empty();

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
                    .forObjectExactTypes(MethodMatcher.ANY)
                    .forMethods("Use")
                    .shouldBeDetectedAs(new ValueActionFactory<>("Use"))
                    .withMethodParameter(MethodMatcher.ANY)
                    .addDependingDetectionRules(List.of(SETTINGS), SETTINGS_OF_NAMED)
                    .buildForContext(new KeyContext())
                    .withoutDependingDetectionRules();

    GoArgumentSelectionTest() {
        super(List.of(USE));
    }

    @Test
    void followsOnlyTheSelectedPartOfTheArgument() {
        GoAggregator.reset();
        GoVerifier.verify("engine/ArgumentSelection.go", this);
    }

    @Override
    public void update(@Nonnull Finding<GoCheck, Tree, Symbol, GoScanContext> finding) {
        var store = finding.detectionStore();
        // A skipped dependency leaves no child at all, rather than an empty one.
        assertThat(store.getChildren()).hasSizeLessThanOrEqualTo(1);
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
