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
package com.ibm.engine.rule.builder;

import static com.ibm.engine.detection.MethodMatcher.ANY;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrowsExactly;

import com.ibm.engine.model.context.PRNGContext;
import com.ibm.engine.model.factory.AlgorithmFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.Parameter;
import org.junit.jupiter.api.Test;

class DetectionRuleBuilderFollowedObjectTest {

    @Test
    void declaresTheParameterThatReceivesTheFollowedObject() {
        IDetectionRule<Object> rule =
                new DetectionRuleBuilder<>()
                        .createDetectionRule()
                        .forObjectTypes("com.example.Foo")
                        .forMethods("bar")
                        .withMethodParameter(ANY)
                        .withMethodParameter(ANY)
                        .receivesFollowedObject()
                        .withMethodParameter(ANY)
                        .shouldBeDetectedAs(new AlgorithmFactory<>())
                        .buildForContext(new PRNGContext())
                        .withoutDependingDetectionRules();

        assertThat(rule.followedObjectIndex()).hasValue(1);
        assertThat(((DetectionRule<Object>) rule).parameters())
                .extracting(Parameter::receivesFollowedObject)
                .containsExactly(false, true, false);
    }

    @Test
    void ruleWithoutDeclarationHasNoPosition() {
        IDetectionRule<Object> rule =
                new DetectionRuleBuilder<>()
                        .createDetectionRule()
                        .forObjectTypes("com.example.Foo")
                        .forMethods("bar")
                        .withMethodParameter(ANY)
                        .withMethodParameter(ANY)
                        .buildForContext(new PRNGContext())
                        .withoutDependingDetectionRules();

        assertThat(rule.followedObjectIndex()).isEmpty();
    }

    @Test
    void ruleWithAnyParametersHasNoPosition() {
        IDetectionRule<Object> rule =
                new DetectionRuleBuilder<>()
                        .createDetectionRule()
                        .forObjectTypes("com.example.Foo")
                        .forMethods("bar")
                        .shouldBeDetectedAs(new ValueActionFactory<>("bar"))
                        .withAnyParameters()
                        .buildForContext(new PRNGContext())
                        .withoutDependingDetectionRules();

        assertThat(rule.followedObjectIndex()).isEmpty();
    }

    @Test
    void secondDeclarationThrows() {
        assertThrowsExactly(
                IllegalStateException.class,
                () ->
                        new DetectionRuleBuilder<>()
                                .createDetectionRule()
                                .forObjectTypes("com.example.Foo")
                                .forMethods("bar")
                                .withMethodParameter(ANY)
                                .receivesFollowedObject()
                                .withMethodParameter(ANY)
                                .receivesFollowedObject());
    }
}
