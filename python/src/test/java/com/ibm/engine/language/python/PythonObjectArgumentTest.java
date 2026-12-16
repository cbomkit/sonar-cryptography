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
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.ProtocolContext;
import com.ibm.engine.model.factory.IActionFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.plugin.rules.PythonInventoryRule;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PythonObjectArgumentTest extends PythonInventoryRule {
    private static final List<IDetectionRule<Tree>> PRODUCERS =
            List.of(
                    new DetectionRuleBuilder<Tree>()
                            .createDetectionRule()
                            .forObjectExactTypes("ssl")
                            .forMethods("create_default_context")
                            .shouldBeDetectedAs(snapshot("default", "purpose"))
                            .withAnyParameters()
                            .buildForContext(new ProtocolContext())
                            .withoutDependingDetectionRules(),
                    new DetectionRuleBuilder<Tree>()
                            .createDetectionRule()
                            .forObjectExactTypes("ssl.SSLContext")
                            .forConstructor()
                            .shouldBeDetectedAs(snapshot("context", "protocol"))
                            .withNamedMethodParameter("protocol", ANY)
                            .buildForContext(new ProtocolContext())
                            .withoutDependingDetectionRules());

    private static final IDetectionRule<Tree> CONNECT =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("transport.Client")
                    .forMethods("connect")
                    .shouldBeDetectedAs(new ValueActionFactory<>("connect"))
                    .withOptionalNamedMethodParameter("pair", ANY)
                    .addDependingDetectionRules(PRODUCERS, PythonObject.sequenceElement(0, 2))
                    .withOptionalNamedMethodParameter("context", ANY)
                    .addDependingDetectionRules(PRODUCERS)
                    .withOptionalNamedMethodParameter("reverse", ANY)
                    .addDependingDetectionRules(PRODUCERS, PythonObject.sequenceElement(1, 2))
                    .buildForContext(new ProtocolContext())
                    .withoutDependingDetectionRules();

    PythonObjectArgumentTest() {
        super(List.of(CONNECT));
    }

    private static IActionFactory<Tree> snapshot(String kind, String argument) {
        return PythonObject.action(object -> {
            String value =
                    "%s(%s) min=%s max=%s"
                            .formatted(
                                    kind,
                                    object.argument(argument, 0).orElse("-"),
                                    object.attribute("minimum_version").orElse("-"),
                                    object.attribute("maximum_version").orElse("-"));
            return Optional.of(new ValueAction<>(value, object.useSite()));
        });
    }

    @Override
    public void update(@Nonnull Finding<PythonCheck, Tree, Symbol, PythonVisitorContext> finding) {
        var store = finding.detectionStore();
        var values =
                store.getChildren().stream()
                        .flatMap(child -> child.getDetectionValues().stream())
                        .toList();
        assertThat(values)
                .hasSizeLessThanOrEqualTo(1)
                .allSatisfy(
                        value -> assertThat(value.getLocation()).isSameAs(finding.getMarkerTree()));
        String result = values.stream().map(IValue::asString).findFirst().orElse("no object");
        store.getScanContext().reportIssue(this, finding.getMarkerTree(), result);
    }

    @Test
    void observesTheSelectedObjectAtEachUse() {
        PythonCheckVerifier.verify("src/test/files/engine/ObjectArguments.py", this);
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
