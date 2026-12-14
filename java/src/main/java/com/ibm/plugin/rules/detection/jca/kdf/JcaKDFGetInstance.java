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
package com.ibm.plugin.rules.detection.jca.kdf;

import static com.ibm.plugin.rules.detection.TypeShortcuts.STRING_TYPE;

import com.ibm.engine.model.context.KeyDerivationFunctionContext;
import com.ibm.engine.model.factory.AlgorithmFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * {@code javax.crypto.KDF.getInstance}, the key derivation API of the JDK (JEP 510, Java 25), whose
 * standard algorithms are {@code HKDF-SHA256}, {@code HKDF-SHA384} and {@code HKDF-SHA512}.
 */
@LibraryVersions(
        library = "jdk",
        platform = true,
        since = "24",
        note = "Preview in 24, final in 25")
public final class JcaKDFGetInstance extends DetectionRuleSet<Tree> {

    private static final String PROVIDER_TYPE = "java.security.Provider";
    private static final String KDF_PARAMETERS_TYPE = "javax.crypto.KDFParameters";

    @Nonnull
    private static IDetectionRule.PositionBuilder<Tree> getInstance() {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes("javax.crypto.KDF")
                .forMethods("getInstance")
                .withMethodParameter(STRING_TYPE)
                .shouldBeDetectedAs(new AlgorithmFactory<>());
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(
                getInstance()
                        .buildForContext(new KeyDerivationFunctionContext())
                        .withoutDependingDetectionRules(),
                getInstance()
                        .withMethodParameter(PROVIDER_TYPE)
                        .buildForContext(new KeyDerivationFunctionContext())
                        .withoutDependingDetectionRules(),
                getInstance()
                        .withMethodParameter(STRING_TYPE)
                        .buildForContext(new KeyDerivationFunctionContext())
                        .withoutDependingDetectionRules(),
                getInstance()
                        .withMethodParameter(KDF_PARAMETERS_TYPE)
                        .buildForContext(new KeyDerivationFunctionContext())
                        .withoutDependingDetectionRules(),
                getInstance()
                        .withMethodParameter(KDF_PARAMETERS_TYPE)
                        .withMethodParameter(PROVIDER_TYPE)
                        .buildForContext(new KeyDerivationFunctionContext())
                        .withoutDependingDetectionRules(),
                getInstance()
                        .withMethodParameter(KDF_PARAMETERS_TYPE)
                        .withMethodParameter(STRING_TYPE)
                        .buildForContext(new KeyDerivationFunctionContext())
                        .withoutDependingDetectionRules());
    }
}
