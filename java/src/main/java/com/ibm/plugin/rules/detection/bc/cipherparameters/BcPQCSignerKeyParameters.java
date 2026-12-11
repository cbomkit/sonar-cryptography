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
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.model.factory.AlgorithmParameterFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Captures the parameter set of the SLH-DSA, MAYO and SNOVA private and public key parameters, so
 * that a signer initialised with one of them reports e.g. {@code SLH-DSA-SHA2-128s}.
 *
 * <p>Every constructor takes the parameter set first and key bytes after it, in counts that vary by
 * class. Bouncy Castle 1.82 also added the SLH-DSA classes under {@code crypto.params}, with a
 * parameter-set type of its own in that package.
 */
public final class BcPQCSignerKeyParameters extends DetectionRuleSet<Tree> {

    private static final String PQC = "org.bouncycastle.pqc.crypto.";
    private static final String PARAMS = "org.bouncycastle.crypto.params.";

    @Nonnull
    private static IDetectionRule<Tree> constructor(
            @Nonnull String type, @Nonnull String parameterSetType) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes(type)
                .forConstructor()
                .withMethodParameter(parameterSetType)
                .shouldBeDetectedAs(new AlgorithmParameterFactory<>(AlgorithmParameter.Kind.ANY))
                .withMethodParameter("byte[]")
                .buildForContext(new SignatureContext())
                .inBundle(() -> "Bc")
                .withoutDependingDetectionRules();
    }

    /** The SLH-DSA private key built from its seed, PRF, public seed and root. */
    @Nonnull
    private static IDetectionRule<Tree> slhDsaPrivateKeyFromComponents(
            @Nonnull String type, @Nonnull String parameterSetType) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes(type)
                .forConstructor()
                .withMethodParameter(parameterSetType)
                .shouldBeDetectedAs(new AlgorithmParameterFactory<>(AlgorithmParameter.Kind.ANY))
                .withMethodParameter("byte[]")
                .withMethodParameter("byte[]")
                .withMethodParameter("byte[]")
                .withMethodParameter("byte[]")
                .buildForContext(new SignatureContext())
                .inBundle(() -> "Bc")
                .withoutDependingDetectionRules();
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        final String slhDsa = PQC + "slhdsa.SLHDSAParameters";
        final String slhDsaParams = PARAMS + "SLHDSAParameters";
        final String mayo = PQC + "mayo.MayoParameters";
        final String snova = PQC + "snova.SnovaParameters";
        return List.of(
                constructor(PQC + "slhdsa.SLHDSAPrivateKeyParameters", slhDsa),
                slhDsaPrivateKeyFromComponents(PQC + "slhdsa.SLHDSAPrivateKeyParameters", slhDsa),
                constructor(PQC + "slhdsa.SLHDSAPublicKeyParameters", slhDsa),
                constructor(PARAMS + "SLHDSAPrivateKeyParameters", slhDsaParams),
                slhDsaPrivateKeyFromComponents(PARAMS + "SLHDSAPrivateKeyParameters", slhDsaParams),
                constructor(PARAMS + "SLHDSAPublicKeyParameters", slhDsaParams),
                constructor(PQC + "mayo.MayoPrivateKeyParameters", mayo),
                constructor(PQC + "mayo.MayoPublicKeyParameters", mayo),
                constructor(PQC + "snova.SnovaPrivateKeyParameters", snova),
                constructor(PQC + "snova.SnovaPublicKeyParameters", snova));
    }
}
