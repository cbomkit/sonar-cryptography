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
package com.ibm.plugin.rules.resolve;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.Finding;
import com.ibm.engine.language.java.JavaArgumentTrace;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.model.factory.AlgorithmFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.TestBase;
import com.ibm.plugin.TestJars;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

/** Test-local rules keep the engine independent of Nimbus while using its real API. */
class ResolveBuilderArgumentTest extends TestBase {
    private static final String JOSE = "com.nimbusds.jose.";

    private static final IDetectionRule<Tree> HEADER =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(JOSE + "JWSHeader", JOSE + "JWSHeader$Builder")
                    .forConstructor()
                    .withMethodParameter(JOSE + "JWSAlgorithm")
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .buildForContext(new SignatureContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SIGN =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(JOSE + "JWSObject")
                    .forMethods("sign")
                    .shouldBeDetectedAs(new ValueActionFactory<>("sign"))
                    .withAnyParameters()
                    .buildForContext(new SignatureContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> TOKEN =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(JOSE + "JWSObject")
                    .forConstructor()
                    .shouldBeDetectedAs(new ValueActionFactory<>("token"))
                    .withMethodParameter(JOSE + "JWSHeader")
                    .addDependingDetectionRules(
                            List.of(HEADER),
                            JavaArgumentTrace.builder(
                                    JOSE + "JWSHeader$Builder", "build", "keyID", "type"))
                    .withMethodParameter(JOSE + "Payload")
                    .buildForContext(new SignatureContext())
                    .withDependingDetectionRules(List.of(SIGN));

    ResolveBuilderArgumentTest() {
        super(List.of(TOKEN));
    }

    @Test
    void suppliesEachTokenOnlyTheAlgorithmOfItsOwnHeader() {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/resolve/ResolveBuilderArgumentTestFile.java")
                .withChecks(this)
                .withClassPath(List.of(TestJars.jar("nimbus-jose-jwt-9.40.jar")))
                .verifyIssues();
    }

    @Override
    public void update(@Nonnull Finding<JavaCheck, Tree, Symbol, JavaFileScannerContext> finding) {
        final DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> token =
                finding.detectionStore();
        assertThat(token.getActionValue()).map(IValue::asString).hasValue("token");

        // The follow-up call on the token is found whether or not its header resolves.
        final List<DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext>> calls =
                token.getChildrenForMethod();
        assertThat(calls)
                .singleElement()
                .satisfies(sign ->
                        assertThat(sign.getActionValue()).map(IValue::asString).hasValue("sign"));

        // At most one header value, and it never comes from another token's header.
        final List<IValue<Tree>> algorithms =
                token.getChildrenForParameterWithId(0).orElse(List.of()).stream()
                        .flatMap(header -> header.getDetectionValues().stream())
                        .toList();
        assertThat(algorithms).hasSizeLessThanOrEqualTo(1);
        final String algorithm = algorithms.isEmpty() ? "-" : algorithms.getFirst().asString();
        token.getScanContext().reportIssue(this, finding.getMarkerTree(), algorithm);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        // update() checks each finding directly.
    }
}
