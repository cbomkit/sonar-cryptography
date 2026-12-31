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
package com.ibm.plugin.rules.detection.jca.keygenerator;

import com.ibm.engine.language.java.JavaNamedSpecFactory;
import com.ibm.engine.model.AlgorithmParameter;
import com.ibm.engine.model.Size;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.factory.AlgorithmParameterFactory;
import com.ibm.engine.model.factory.KeySizeFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.plugin.rules.detection.jca.algorithmspec.JcaAlgorithmParameterSpec;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

@LibraryVersions(library = "jdk", platform = true, note = "every release")
public final class JcaKeyPairGeneratorInitialize extends DetectionRuleSet<Tree> {

    private static final IDetectionRule<Tree> KEY_PAIR_INIT_1 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("java.security.KeyPairGenerator")
                    .forMethods("initialize")
                    .withMethodParameter("int")
                    .shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BIT))
                    .buildForContext(new KeyContext(Map.of("kind", "NONE")))
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> KEY_PAIR_INIT_2 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("java.security.KeyPairGenerator")
                    .forMethods("initialize")
                    .withMethodParameter("int")
                    .shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BIT))
                    .withMethodParameter("java.security.SecureRandom")
                    .buildForContext(new KeyContext(Map.of("kind", "NONE")))
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> KEY_PAIR_INIT_3 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("java.security.KeyPairGenerator")
                    .forMethods("initialize")
                    .withMethodParameter("java.security.spec.AlgorithmParameterSpec")
                    .addDependingDetectionRules(RuleSets.rulesOf(JcaAlgorithmParameterSpec.class))
                    .buildForContext(new KeyContext(Map.of("kind", "NONE")))
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> KEY_PAIR_INIT_4 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("java.security.KeyPairGenerator")
                    .forMethods("initialize")
                    .withMethodParameter("java.security.spec.AlgorithmParameterSpec")
                    .addDependingDetectionRules(RuleSets.rulesOf(JcaAlgorithmParameterSpec.class))
                    .withMethodParameter("java.security.SecureRandom")
                    .buildForContext(new KeyContext(Map.of("kind", "NONE")))
                    .withoutDependingDetectionRules();

    // The constants of NamedParameterSpec are not calls, so the argument itself is resolved.
    private static final JavaNamedSpecFactory NAMED_PARAMETER_SPEC =
            new JavaNamedSpecFactory(
                    "java.security.spec.NamedParameterSpec",
                    new AlgorithmParameterFactory<>(AlgorithmParameter.Kind.ANY));

    private static final IDetectionRule<Tree> KEY_PAIR_INIT_5 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("java.security.KeyPairGenerator")
                    .forMethods("initialize")
                    .withMethodParameterMatchExactType("java.security.spec.NamedParameterSpec")
                    .shouldBeDetectedAs(NAMED_PARAMETER_SPEC)
                    .buildForContext(new KeyContext(Map.of("kind", "NONE")))
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> KEY_PAIR_INIT_6 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("java.security.KeyPairGenerator")
                    .forMethods("initialize")
                    .withMethodParameterMatchExactType("java.security.spec.NamedParameterSpec")
                    .shouldBeDetectedAs(NAMED_PARAMETER_SPEC)
                    .withMethodParameter("java.security.SecureRandom")
                    .buildForContext(new KeyContext(Map.of("kind", "NONE")))
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(
                KEY_PAIR_INIT_1,
                KEY_PAIR_INIT_2,
                KEY_PAIR_INIT_3,
                KEY_PAIR_INIT_4,
                KEY_PAIR_INIT_5,
                KEY_PAIR_INIT_6);
    }
}
