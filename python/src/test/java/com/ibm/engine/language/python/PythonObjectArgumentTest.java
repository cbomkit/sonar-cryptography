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
package com.ibm.engine.language.python;

import static com.ibm.engine.detection.MethodMatcher.ANY;
import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.Finding;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.ProtocolContext;
import com.ibm.engine.model.factory.ParameterIdentifierFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.plugin.rules.PythonInventoryRule;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PythonObjectArgumentTest extends PythonInventoryRule {
    private static final List<IDetectionRule<Tree>> SETTINGS =
            List.of(
                    PythonArgumentTrace.attribute(
                            "minimum_version",
                            new ParameterIdentifierFactory<>(),
                            new ProtocolContext(Map.of("bound", "min"))),
                    PythonArgumentTrace.attribute(
                            "maximum_version",
                            new ParameterIdentifierFactory<>(),
                            new ProtocolContext(Map.of("bound", "max"))));

    private static final List<IDetectionRule<Tree>> PRODUCERS =
            List.of(
                    new DetectionRuleBuilder<Tree>()
                            .createDetectionRule()
                            .forObjectExactTypes("ssl")
                            .forMethods("create_default_context")
                            .shouldBeDetectedAs(new ValueActionFactory<>("default"))
                            .withOptionalNamedMethodParameter("purpose", ANY)
                            .shouldBeDetectedAs(new ParameterIdentifierFactory<>())
                            .buildForContext(new ProtocolContext())
                            .withDependingDetectionRules(SETTINGS),
                    new DetectionRuleBuilder<Tree>()
                            .createDetectionRule()
                            .forObjectExactTypes("ssl.SSLContext")
                            .forConstructor()
                            .shouldBeDetectedAs(new ValueActionFactory<>("context"))
                            .withNamedMethodParameter("protocol", ANY)
                            .shouldBeDetectedAs(new ParameterIdentifierFactory<>())
                            .buildForContext(new ProtocolContext())
                            .withDependingDetectionRules(SETTINGS));

    private static final IDetectionRule<Tree> CONNECT =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("transport.Client")
                    .forMethods("connect")
                    .shouldBeDetectedAs(new ValueActionFactory<>("connect"))
                    .withOptionalNamedMethodParameter("pair", ANY)
                    .addDependingDetectionRules(
                            PRODUCERS, PythonArgumentTrace.sequenceElement(0, 2))
                    .withOptionalNamedMethodParameter("context", ANY)
                    .addDependingDetectionRules(PRODUCERS)
                    .withOptionalNamedMethodParameter("reverse", ANY)
                    .addDependingDetectionRules(
                            PRODUCERS, PythonArgumentTrace.sequenceElement(1, 2))
                    .buildForContext(new ProtocolContext())
                    .withoutDependingDetectionRules();

    PythonObjectArgumentTest() {
        super(List.of(CONNECT));
    }

    @Override
    public void update(@Nonnull Finding<PythonCheck, Tree, Symbol, PythonVisitorContext> finding) {
        var store = finding.detectionStore();
        var producers =
                store.getChildren().stream()
                        .filter(child -> child.getActionValue().isPresent())
                        .toList();
        assertThat(producers).hasSizeLessThanOrEqualTo(1);
        String result = "no object";
        if (!producers.isEmpty()) {
            var producer = producers.getFirst();
            Tree source = producer.getActionValue().orElseThrow().getLocation();
            assertThat(source)
                    .isInstanceOf(CallExpression.class)
                    .isNotSameAs(finding.getMarkerTree());
            assertThat(producer.getDetectionValues())
                    .allSatisfy(value -> assertThat(value.getLocation()).isSameAs(source));
            assertThat(producer.getChildrenForMethod()).hasSize(2);
            Map<String, String> bounds = new HashMap<>();
            for (var setting : producer.getChildrenForMethod()) {
                String bound = setting.getDetectionValueContext().get("bound").orElseThrow();
                assertThat(setting.getDetectionValues()).hasSizeLessThanOrEqualTo(1);
                for (var value : setting.getDetectionValues()) {
                    assertThat(value.getLocation()).isSameAs(finding.getMarkerTree());
                    bounds.put(bound, value.asString());
                }
            }
            var values = producer.getDetectionValues();
            assertThat(values).hasSizeBetween(1, 2);
            result =
                    "%s(%s) min=%s max=%s"
                            .formatted(
                                    producer.getActionValue().orElseThrow().asString(),
                                    values.stream()
                                            .skip(1)
                                            .map(IValue::asString)
                                            .findFirst()
                                            .orElse("-"),
                                    bounds.getOrDefault("min", "-"),
                                    bounds.getOrDefault("max", "-"));
        }
        store.getScanContext().reportIssue(this, finding.getMarkerTree(), result);
    }

    @Test
    void observesTheSelectedObjectAtEachUse() {
        PythonCheckVerifier.verify("src/test/files/engine/ObjectArguments.py", this);
    }

    @Test
    void followsEachBindingAtTheReadThatUsesIt() {
        PythonCheckVerifier.verify("src/test/files/engine/ObjectReassignments.py", this);
    }

    @Test
    void rejectsUnknownOriginsAndMalformedSequences() {
        PythonCheckVerifier.verify("src/test/files/engine/UnknownObjects.py", this);
    }

    @Test
    void ambiguousWritesOnlyInvalidateTheAffectedAttributes() {
        PythonCheckVerifier.verify("src/test/files/engine/ObjectWrites.py", this);
    }
}
