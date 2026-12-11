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

import static com.ibm.plugin.rules.detection.bc.cipherparameters.BcParameterSetRules.parameterSetThenKeyBytes;

import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import java.util.List;
import java.util.stream.Stream;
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
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        final String slhDsa = PQC + "slhdsa.SLHDSAParameters";
        final String slhDsaParams = PARAMS + "SLHDSAParameters";
        final String mayo = PQC + "mayo.MayoParameters";
        final String snova = PQC + "snova.SnovaParameters";
        // the SLH-DSA private key is also built from its seed, PRF, public seed and root
        final List<Integer> slhDsaPrivate = List.of(1, 4);
        final List<Integer> oneKey = List.of(1);
        return Stream.of(
                        rules(PQC + "slhdsa.SLHDSAPrivateKeyParameters", slhDsa, slhDsaPrivate),
                        rules(PQC + "slhdsa.SLHDSAPublicKeyParameters", slhDsa, oneKey),
                        rules(PARAMS + "SLHDSAPrivateKeyParameters", slhDsaParams, slhDsaPrivate),
                        rules(PARAMS + "SLHDSAPublicKeyParameters", slhDsaParams, oneKey),
                        rules(PQC + "mayo.MayoPrivateKeyParameters", mayo, oneKey),
                        rules(PQC + "mayo.MayoPublicKeyParameters", mayo, oneKey),
                        rules(PQC + "snova.SnovaPrivateKeyParameters", snova, oneKey),
                        rules(PQC + "snova.SnovaPublicKeyParameters", snova, oneKey))
                .flatMap(List::stream)
                .toList();
    }

    @Nonnull
    private static List<IDetectionRule<Tree>> rules(
            @Nonnull String type,
            @Nonnull String parameterSetType,
            @Nonnull List<Integer> keyByteArrayCounts) {
        return parameterSetThenKeyBytes(
                type, parameterSetType, new SignatureContext(), keyByteArrayCounts);
    }
}
