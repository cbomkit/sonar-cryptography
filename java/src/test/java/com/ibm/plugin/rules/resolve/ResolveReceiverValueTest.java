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
package com.ibm.plugin.rules.resolve;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.Finding;
import com.ibm.engine.language.java.JavaReceiverValue;
import com.ibm.engine.language.java.JavaStaticField;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.ParameterIdentifier;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.model.factory.ParameterIdentifierFactory;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.TestBase;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

/** The engine must supply one finding per document before any translation takes place. */
class ResolveReceiverValueTest extends TestBase {
    private static final JavaReceiverValue CHARSET =
            new JavaReceiverValue(new ParameterIdentifierFactory<>());
    private static final IDetectionRule<Tree> FORMAT =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("example.Format")
                    .forConstructor()
                    .shouldBeDetectedAs(CHARSET.fromParameter(0))
                    .withMethodParameter("java.nio.charset.Charset")
                    .shouldBeDetectedAs(
                            new JavaStaticField(
                                    "java.nio.charset.StandardCharsets",
                                    new ParameterIdentifierFactory<>()))
                    .buildForContext(new SignatureContext())
                    .withoutDependingDetectionRules();
    private static final IDetectionRule<Tree> WRITE =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("example.Format")
                    .forMethods("write")
                    .shouldBeDetectedAs(CHARSET.onInvocation())
                    .withMethodParameter("example.Document")
                    .buildForContext(new SignatureContext())
                    .withoutDependingDetectionRules();
    private static final IDetectionRule<Tree> DOCUMENT =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("example.Document")
                    .forConstructor()
                    .shouldBeDetectedAs(CHARSET.forArgument("document"))
                    .withAnyParameters()
                    .buildForContext(new SignatureContext())
                    .withoutDependingDetectionRules();

    ResolveReceiverValueTest() {
        super(List.of(FORMAT, WRITE, DOCUMENT));
    }

    @Test
    void attachesAConstantOnlyWhenEveryUseAgrees() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/resolve/ResolveReceiverValueTestFile.java")
                .withChecks(this)
                .withClassPath(List.of())
                .verifyIssues();
    }

    @Override
    public void update(@Nonnull Finding<JavaCheck, Tree, Symbol, JavaFileScannerContext> finding) {
        var store = finding.detectionStore();
        assertThat(store.getActionValue()).map(IValue::asString).hasValue("document");
        var children = store.getChildrenForMethod();
        assertThat(children).hasSizeLessThanOrEqualTo(1);
        String value = "-";
        if (!children.isEmpty()) {
            var captured = children.getFirst().getDetectionValues();
            assertThat(captured).singleElement().isInstanceOf(ParameterIdentifier.class);
            assertThat(captured.getFirst().getLocation()).isSameAs(finding.getMarkerTree());
            value = captured.getFirst().asString();
        }
        store.getScanContext().reportIssue(this, finding.getMarkerTree(), value);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        // update() checks the raw findings.
    }
}
