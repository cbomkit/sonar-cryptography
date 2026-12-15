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
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * {@code javax.crypto.KEM.getInstance}, the key encapsulation API of the JDK (JEP 452, Java 21),
 * which provides ML-KEM from Java 24 (JEP 496). The algorithm is detected under a {@link
 * KeyContext} of {@code kind = "KEM"}, as the Go and C# rules for ML-KEM do.
 */
@LibraryVersions(
        library = "jdk",
        platform = true,
        since = "17",
        note = "JDK 21 API backported to 17u")
public final class JcaKEMGetInstance extends DetectionRuleSet<Tree> {

    @Nonnull
    private static IDetectionRule.PositionBuilder<Tree> getInstance() {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes("javax.crypto.KEM")
                .forMethods("getInstance")
                .withMethodParameter(STRING_TYPE)
                .shouldBeDetectedAs(new AlgorithmFactory<>());
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        final List<IDetectionRule<Tree>> operations = RuleSets.rulesOf(JcaKEMOperations.class);
        return List.of(
                getInstance()
                        .buildForContext(new KeyContext(Map.of("kind", "KEM")))
                        .withDependingDetectionRules(operations),
                getInstance()
                        .withMethodParameter("java.security.Provider")
                        .buildForContext(new KeyContext(Map.of("kind", "KEM")))
                        .withDependingDetectionRules(operations),
                getInstance()
                        .withMethodParameter(STRING_TYPE)
                        .buildForContext(new KeyContext(Map.of("kind", "KEM")))
                        .withDependingDetectionRules(operations));
    }
}
