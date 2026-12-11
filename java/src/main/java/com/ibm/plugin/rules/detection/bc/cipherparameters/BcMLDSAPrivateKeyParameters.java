/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2025 PQCA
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
import com.ibm.engine.model.context.PrivateKeyContext;
import com.ibm.engine.model.factory.AlgorithmParameterFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

@SuppressWarnings("java:S1192")
@LibraryVersions(
        library = "bcprov",
        since = "1.79",
        until = "1.86",
        note = "copied to crypto.params in 1.84, removed from pqc.crypto in 1.86")
public final class BcMLDSAPrivateKeyParameters extends DetectionRuleSet<Tree> {

    private static final IDetectionRule<Tree> MLDSA_PRIVATE_KEY_PARAMETERS_1 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters")
                    .forConstructor()
                    .withMethodParameter("org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters")
                    .shouldBeDetectedAs(
                            new AlgorithmParameterFactory<>(AlgorithmParameter.Kind.ANY))
                    .withMethodParameter("byte[]")
                    .buildForContext(new PrivateKeyContext(Map.of("kind", "MLDSA")))
                    .inBundle(() -> "Bc")
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> MLDSA_PRIVATE_KEY_PARAMETERS_2 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters")
                    .forConstructor()
                    .withMethodParameter("org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters")
                    .shouldBeDetectedAs(
                            new AlgorithmParameterFactory<>(AlgorithmParameter.Kind.ANY))
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .buildForContext(new PrivateKeyContext(Map.of("kind", "MLDSA")))
                    .inBundle(() -> "Bc")
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> MLDSA_PRIVATE_KEY_PARAMETERS_3 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters")
                    .forConstructor()
                    .withMethodParameter("org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters")
                    .shouldBeDetectedAs(
                            new AlgorithmParameterFactory<>(AlgorithmParameter.Kind.ANY))
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .withMethodParameter("byte[]")
                    .buildForContext(new PrivateKeyContext(Map.of("kind", "MLDSA")))
                    .inBundle(() -> "Bc")
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> MLDSA_PRIVATE_KEY_PARAMETERS_4 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters")
                    .forConstructor()
                    .withMethodParameter("org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters")
                    .shouldBeDetectedAs(
                            new AlgorithmParameterFactory<>(AlgorithmParameter.Kind.ANY))
                    .withMethodParameter("byte[]")
                    .withMethodParameter(
                            "org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters")
                    .addDependingDetectionRules(RuleSets.rulesOf(BcMLDSAPublicKeyParameters.class))
                    .buildForContext(new PrivateKeyContext(Map.of("kind", "MLDSA")))
                    .inBundle(() -> "Bc")
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(
                MLDSA_PRIVATE_KEY_PARAMETERS_1,
                MLDSA_PRIVATE_KEY_PARAMETERS_2,
                MLDSA_PRIVATE_KEY_PARAMETERS_3,
                MLDSA_PRIVATE_KEY_PARAMETERS_4);
    }
}
