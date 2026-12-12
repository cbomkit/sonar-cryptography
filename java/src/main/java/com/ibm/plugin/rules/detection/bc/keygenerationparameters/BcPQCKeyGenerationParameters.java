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
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Captures the parameter set given to the post-quantum {@code KeyGenerationParameters}, such as
 * {@code new MLDSAKeyGenerationParameters(random, MLDSAParameters.ml_dsa_65)}.
 *
 * <p>Each class lives in its own {@code pqc.crypto} package. Bouncy Castle 1.84 copied the ML-DSA,
 * ML-KEM and SLH-DSA ones to {@code crypto.params}, and 1.86 removed them from {@code pqc.crypto}.
 * The parameter-set argument is declared as {@code *} because its type differs between those
 * packages; the exact owner type already fixes which constructor this is.
 */
@LibraryVersions(library = "bcprov", note = "every release")
public final class BcPQCKeyGenerationParameters extends DetectionRuleSet<Tree> {

    private static final String PQC = "org.bouncycastle.pqc.crypto.";
    private static final String PARAMS = "org.bouncycastle.crypto.params.";

    @Nonnull
    private static IDetectionRule<Tree> constructor(@Nonnull String type) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes(type)
                .forConstructor()
                .withMethodParameter("java.security.SecureRandom")
                .withMethodParameter(ANY)
                .shouldBeDetectedAs(new AlgorithmParameterFactory<>(AlgorithmParameter.Kind.ANY))
                .buildForContext(new KeyContext())
                .inBundle(() -> "Bc")
                .withoutDependingDetectionRules();
    }

    @LibraryVersions(
            library = "bcprov",
            since = "1.79",
            until = "1.86",
            note = "removed from pqc.crypto")
    static final class From179Until186 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return Stream.of("mldsa.MLDSA", "mlkem.MLKEM", "slhdsa.SLHDSA")
                    .map(name -> constructor(PQC + name + "KeyGenerationParameters"))
                    .toList();
        }
    }

    @LibraryVersions(library = "bcprov", since = "1.81", note = "added")
    static final class Since181 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(
                    constructor(PQC + "mayo.MayoKeyGenerationParameters"),
                    constructor(PQC + "snova.SnovaKeyGenerationParameters"));
        }
    }

    @LibraryVersions(library = "bcprov", since = "1.84", note = "copied to crypto.params")
    static final class Since184 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return Stream.of("MLDSA", "MLKEM", "SLHDSA")
                    .map(name -> constructor(PARAMS + name + "KeyGenerationParameters"))
                    .toList();
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(From179Until186.class, Since181.class, Since184.class)
                .flatMap(set -> RuleSets.rulesOf(set).stream())
                .toList();
    }
}
