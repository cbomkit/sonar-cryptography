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
package com.ibm.plugin.rules.detection.bc.cipherparameters;

import com.ibm.engine.model.AlgorithmParameter;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.model.factory.AlgorithmParameterFactory;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/** Builds the key-parameter rules that capture a parameter set given as the first argument. */
final class BcParameterSetRules {

    private BcParameterSetRules() {
        // utility class
    }

    /**
     * {@code new <type>(<parameterSet>, byte[]...)}, one rule for each number of key byte arrays,
     * since Java rules are matched by arity.
     */
    @Nonnull
    static List<IDetectionRule<Tree>> parameterSetThenKeyBytes(
            @Nonnull String type,
            @Nonnull String parameterSetType,
            @Nonnull DetectionContext context,
            @Nonnull List<Integer> keyByteArrayCounts) {
        return keyByteArrayCounts.stream()
                .map(count -> parameterSetThenKeyBytes(type, parameterSetType, context, count))
                .toList();
    }

    @Nonnull
    private static IDetectionRule<Tree> parameterSetThenKeyBytes(
            @Nonnull String type,
            @Nonnull String parameterSetType,
            @Nonnull DetectionContext context,
            int keyByteArrays) {
        IDetectionRule.ParametersFactoryBuilder<Tree> rule =
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectExactTypes(type)
                        .forConstructor()
                        .withMethodParameter(parameterSetType)
                        .shouldBeDetectedAs(
                                new AlgorithmParameterFactory<>(AlgorithmParameter.Kind.ANY))
                        .withMethodParameter("byte[]");
        for (int i = 1; i < keyByteArrays; i++) {
            rule = rule.withMethodParameter("byte[]");
        }
        return rule.buildForContext(context).inBundle(() -> "Bc").withoutDependingDetectionRules();
    }

    /** {@code new <type>(boolean isPrivate, <parameterSet>)}. */
    @Nonnull
    static IDetectionRule<Tree> flagThenParameterSet(
            @Nonnull String type,
            @Nonnull String parameterSetType,
            @Nonnull DetectionContext context) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes(type)
                .forConstructor()
                .withMethodParameter("boolean")
                .withMethodParameter(parameterSetType)
                .shouldBeDetectedAs(new AlgorithmParameterFactory<>(AlgorithmParameter.Kind.ANY))
                .buildForContext(context)
                .inBundle(() -> "Bc")
                .withoutDependingDetectionRules();
    }
}
