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
package com.ibm.engine.language.java;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.Finding;
import com.ibm.engine.model.Size;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.factory.KeySizeFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.plugin.JavaAggregator;
import com.ibm.plugin.rules.JavaInventoryRule;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.NewClassTree;
import org.sonar.plugins.java.api.tree.Tree;

class JavaArgumentSelectionTest extends JavaInventoryRule {
    private static final IDetectionRule<Tree> SETTINGS =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("example.Settings")
                    .forConstructor()
                    .withMethodParameter("int")
                    .shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BIT))
                    .buildForContext(new KeyContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SET_SIZE =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("example.Settings")
                    .forMethods("setSize")
                    .withMethodParameter("int")
                    .shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BIT))
                    .buildForContext(new KeyContext())
                    .withoutDependingDetectionRules();

    JavaArgumentSelectionTest() {
        super(List.of(consumer("use", SETTINGS), consumer("configured", SET_SIZE)));
    }

    private static IDetectionRule<Tree> consumer(String name, IDetectionRule<Tree> dependency) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes("example.Consumer")
                .forMethods(name)
                .shouldBeDetectedAs(new ValueActionFactory<>(name))
                .withMethodParameter("example.Pair")
                .addDependingDetectionRules(List.of(dependency), JavaArgumentSelectionTest::second)
                .buildForContext(new KeyContext())
                .withoutDependingDetectionRules();
    }

    private static Optional<Tree> second(Tree argument) {
        return argument instanceof NewClassTree pair && pair.arguments().size() == 2
                ? Optional.of(pair.arguments().get(1))
                : Optional.empty();
    }

    @Test
    void tracesOnlyTheSelectedExpression() {
        JavaAggregator.reset();
        CheckVerifier.newVerifier()
                .onFile("src/test/files/engine/ArgumentSelection.java")
                .withChecks(this)
                .verifyIssues();
    }

    @Override
    public void update(@Nonnull Finding<JavaCheck, Tree, Symbol, JavaFileScannerContext> finding) {
        // A rejected selection or an ambiguous local leaves no child.
        var store = finding.detectionStore();
        var children = store.getChildren();
        assertThat(children).hasSizeLessThanOrEqualTo(1);
        String size = "unknown";
        if (!children.isEmpty()) {
            var values = children.getFirst().getDetectionValues();
            assertThat(values).hasSize(1);
            size = values.getFirst().asString();
        }

        // Associate the selected value with the consuming call in the fixture.
        store.getScanContext().reportIssue(this, finding.getMarkerTree(), size);
    }
}
