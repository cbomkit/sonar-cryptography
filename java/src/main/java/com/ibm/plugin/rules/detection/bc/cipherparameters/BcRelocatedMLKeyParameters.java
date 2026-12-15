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

import static com.ibm.plugin.rules.detection.bc.cipherparameters.BcParameterSetRules.flagThenParameterSet;
import static com.ibm.plugin.rules.detection.bc.cipherparameters.BcParameterSetRules.parameterSetThenKeyBytes;

import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.context.PrivateKeyContext;
import com.ibm.engine.model.context.PublicKeyContext;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Captures the parameter set of the ML-KEM and ML-DSA key parameters that Bouncy Castle 1.84 copied
 * from {@code pqc.crypto.mlkem} and {@code pqc.crypto.mldsa} into {@code crypto.params}.
 *
 * <p>Each rule mirrors one for the {@code pqc.crypto} class ({@link BcMLKEMKeyParameters}, {@link
 * BcMLKEMPrivateKeyParameters}, {@link BcMLKEMPublicKeyParameters}, {@link BcMLDSAKeyParameters},
 * {@link BcMLDSAPrivateKeyParameters}, {@link BcMLDSAPublicKeyParameters}), with the same context
 * and the same constructor arities.
 */
@LibraryVersions(library = "bcprov", since = "1.84", note = "copied to crypto.params")
public final class BcRelocatedMLKeyParameters extends DetectionRuleSet<Tree> {

    private static final String PARAMS = "org.bouncycastle.crypto.params.";
    private static final String MLKEM_PARAMETERS = PARAMS + "MLKEMParameters";
    private static final String MLDSA_PARAMETERS = PARAMS + "MLDSAParameters";

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(
                        List.of(
                                flagThenParameterSet(
                                        PARAMS + "MLKEMKeyParameters",
                                        MLKEM_PARAMETERS,
                                        new KeyContext()),
                                flagThenParameterSet(
                                        PARAMS + "MLDSAKeyParameters",
                                        MLDSA_PARAMETERS,
                                        new SignatureContext())),
                        parameterSetThenKeyBytes(
                                PARAMS + "MLKEMPrivateKeyParameters",
                                MLKEM_PARAMETERS,
                                new PrivateKeyContext(Map.of("kind", "MLDSA")),
                                List.of(1, 5, 6)),
                        parameterSetThenKeyBytes(
                                PARAMS + "MLKEMPublicKeyParameters",
                                MLKEM_PARAMETERS,
                                new KeyContext(),
                                List.of(1, 2)),
                        parameterSetThenKeyBytes(
                                PARAMS + "MLDSAPrivateKeyParameters",
                                MLDSA_PARAMETERS,
                                new PrivateKeyContext(Map.of("kind", "MLDSA")),
                                List.of(1, 7, 8)),
                        parameterSetThenKeyBytes(
                                PARAMS + "MLDSAPublicKeyParameters",
                                MLDSA_PARAMETERS,
                                new PublicKeyContext(Map.of("kind", "MLDSA")),
                                List.of(1, 2)))
                .flatMap(List::stream)
                .toList();
    }
}
