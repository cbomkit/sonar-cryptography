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
package com.ibm.plugin.rules.detection.jca.kem;

import static com.ibm.plugin.rules.detection.TypeShortcuts.STRING_TYPE;

import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.factory.AlgorithmFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * {@code javax.crypto.KEM.getInstance}, the key encapsulation API of the JDK (JEP 452, Java 21),
 * which provides ML-KEM from Java 24 (JEP 496). The algorithm is detected under a {@link
 * KeyContext} of {@code kind = "KEM"}, as the Go and C# rules for ML-KEM do.
 */
@SuppressWarnings("java:S1192")
public final class JcaKEMGetInstance extends DetectionRuleSet<Tree> {

    private static final IDetectionRule<Tree> KEM_1 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("javax.crypto.KEM")
                    .forMethods("getInstance")
                    .withMethodParameter(STRING_TYPE)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .buildForContext(new KeyContext(Map.of("kind", "KEM")))
                    .inBundle(() -> "Jca")
                    .withDependingDetectionRules(RuleSets.rulesOf(JcaKEMOperations.class));

    private static final IDetectionRule<Tree> KEM_2 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("javax.crypto.KEM")
                    .forMethods("getInstance")
                    .withMethodParameter(STRING_TYPE)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .withMethodParameter("java.security.Provider")
                    .buildForContext(new KeyContext(Map.of("kind", "KEM")))
                    .inBundle(() -> "Jca")
                    .withDependingDetectionRules(RuleSets.rulesOf(JcaKEMOperations.class));

    private static final IDetectionRule<Tree> KEM_3 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("javax.crypto.KEM")
                    .forMethods("getInstance")
                    .withMethodParameter(STRING_TYPE)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .withMethodParameter(STRING_TYPE)
                    .buildForContext(new KeyContext(Map.of("kind", "KEM")))
                    .inBundle(() -> "Jca")
                    .withDependingDetectionRules(RuleSets.rulesOf(JcaKEMOperations.class));

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(KEM_1, KEM_2, KEM_3);
    }
}
