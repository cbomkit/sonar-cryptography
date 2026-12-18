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

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.Finding;
import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.language.cxx.CxxLanguageTranslation;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.CxxVerifier;
import com.ibm.plugin.TestBase;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

/** A parameter's depending rules reach the call that produced its argument. */
class CxxProducerArgumentTest extends TestBase {

    private static final List<IDetectionRule<AstNode>> DIGESTS =
            Map.of("EVP_sha256", "SHA2-256", "EVP_sha384", "SHA2-384", "EVP_sha512", "SHA2-512")
                    .entrySet()
                    .stream()
                    .map(entry ->
                            new DetectionRuleBuilder<AstNode>()
                                    .createDetectionRule()
                                    .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                                    .forMethods(entry.getKey())
                                    .shouldBeDetectedAs(new ValueActionFactory<>(entry.getValue()))
                                    .withoutParameters()
                                    .buildForContext(new DigestContext())
                                    .withoutDependingDetectionRules())
                    .toList();

    private static final IDetectionRule<AstNode> USE_DIGEST =
            new DetectionRuleBuilder<AstNode>()
                    .createDetectionRule()
                    .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                    .forMethods("use_digest")
                    .shouldBeDetectedAs(new ValueActionFactory<>("use_digest"))
                    .withMethodParameter(MethodMatcher.ANY)
                    .addDependingDetectionRules(DIGESTS)
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    CxxProducerArgumentTest() {
        super(List.of(USE_DIGEST));
    }

    @Test
    void followsAnInlineProducerThroughParentheses() {
        CxxVerifier.verify("rules/detection/CxxProducerArgumentTestFile.c", this);
    }

    @Override
    public void update(
            @Nonnull
                    Finding<SquidCheck<Grammar>, AstNode, Symbol, SquidAstVisitorContext<Grammar>>
                            finding) {
        final DetectionStore<SquidCheck<Grammar>, AstNode, Symbol, SquidAstVisitorContext<Grammar>>
                store = finding.detectionStore();
        final List<String> digests =
                store.getChildren().stream()
                        .flatMap(child -> child.getDetectionValues().stream())
                        .map(IValue::asString)
                        .toList();
        // Each call receives at most the one digest its own argument produced.
        assertThat(digests).hasSizeLessThanOrEqualTo(1);
        store.getScanContext()
                .reportIssue(
                        this,
                        finding.getMarkerTree(),
                        digests.isEmpty() ? "-" : digests.getFirst());
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull
                    DetectionStore<
                                    SquidCheck<Grammar>,
                                    AstNode,
                                    Symbol,
                                    SquidAstVisitorContext<Grammar>>
                            detectionStore,
            @Nonnull List<INode> nodes) {
        // update() checks each finding directly.
    }
}
