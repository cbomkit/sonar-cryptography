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
package com.ibm.plugin.rules.detection.bc.keygenerationparameters;

import static com.ibm.engine.detection.MethodMatcher.ANY;

import com.ibm.engine.model.AlgorithmParameter;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.factory.AlgorithmParameterFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Captures the parameter set given to the post-quantum {@code KeyGenerationParameters}, such as
 * {@code new MLDSAKeyGenerationParameters(random, MLDSAParameters.ml_dsa_65)}.
 *
 * <p>Each class lives in its own {@code pqc.crypto} package and, from Bouncy Castle 1.82 on for
 * ML-DSA, ML-KEM and SLH-DSA, in {@code crypto.params} too. The parameter-set argument is declared
 * as {@code *} because its type differs between those packages; the exact owner type already fixes
 * which constructor this is.
 */
public final class BcPQCKeyGenerationParameters extends DetectionRuleSet<Tree> {

    private static final String PQC = "org.bouncycastle.pqc.crypto.";
    private static final String PARAMS = "org.bouncycastle.crypto.params.";

    @Nonnull
    private static IDetectionRule<Tree> constructor(@Nonnull String... types) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes(types)
                .forConstructor()
                .withMethodParameter("java.security.SecureRandom")
                .withMethodParameter(ANY)
                .shouldBeDetectedAs(new AlgorithmParameterFactory<>(AlgorithmParameter.Kind.ANY))
                .buildForContext(new KeyContext())
                .inBundle(() -> "Bc")
                .withoutDependingDetectionRules();
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(
                constructor(
                        PQC + "mldsa.MLDSAKeyGenerationParameters",
                        PARAMS + "MLDSAKeyGenerationParameters"),
                constructor(
                        PQC + "mlkem.MLKEMKeyGenerationParameters",
                        PARAMS + "MLKEMKeyGenerationParameters"),
                constructor(
                        PQC + "slhdsa.SLHDSAKeyGenerationParameters",
                        PARAMS + "SLHDSAKeyGenerationParameters"),
                constructor(PQC + "mayo.MayoKeyGenerationParameters"),
                constructor(PQC + "snova.SnovaKeyGenerationParameters"));
    }
}
