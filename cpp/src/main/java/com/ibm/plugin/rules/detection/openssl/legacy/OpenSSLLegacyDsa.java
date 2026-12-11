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
package com.ibm.plugin.rules.detection.openssl.legacy;

import com.ibm.engine.language.cxx.CxxLanguageTranslation;
import com.ibm.engine.model.Size;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.context.PrivateKeyContext;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.model.factory.KeySizeFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.sonar.cxx.sslr.api.AstNode;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;

/**
 * Detection rules for OpenSSL legacy DSA APIs.
 *
 * <p>These rules detect direct DSA operations using the legacy (pre-EVP) APIs from dsa.h. These
 * APIs are deprecated but still widely used in existing codebases.
 *
 * <p>Covers: key generation, signing, verification, size/utility, and conversion functions.
 */
@SuppressWarnings("java:S1192")
public final class OpenSSLLegacyDsa extends DetectionRuleSet<AstNode> {

    private static final String BUNDLE = "OpenSSL";

    // Signature functions

    private static final IDetectionRule<AstNode> DSA_SIGN =
            new DetectionRuleBuilder<AstNode>()
                    .createDetectionRule()
                    .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                    .forMethods("DSA_sign")
                    .shouldBeDetectedAs(new ValueActionFactory<>("DSA-SIGN"))
                    .withMethodParameter("*")
                    .withMethodParameter("*")
                    .withMethodParameter("*")
                    .withMethodParameter("*")
                    .withMethodParameter("*")
                    .withMethodParameter("*")
                    .buildForContext(new SignatureContext())
                    .inBundle(() -> BUNDLE)
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<AstNode> DSA_DO_SIGN =
            new DetectionRuleBuilder<AstNode>()
                    .createDetectionRule()
                    .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                    .forMethods("DSA_do_sign")
                    .shouldBeDetectedAs(new ValueActionFactory<>("DSA-SIGN"))
                    .withMethodParameter("*")
                    .withMethodParameter("*")
                    .withMethodParameter("*")
                    .buildForContext(new SignatureContext())
                    .inBundle(() -> BUNDLE)
                    .withoutDependingDetectionRules();

    // Parameter generation: DSA_generate_parameters_ex(dsa, bits, seed, seed_len, counter_ret,
    // h_ret, cb)

    private static final IDetectionRule<AstNode> DSA_GENERATE_PARAMETERS_EX =
            parameterGeneration(true);

    /** A parameter-generation call identifies DSA on its own, or supplies a known key's size. */
    @Nonnull
    private static IDetectionRule<AstNode> parameterGeneration(boolean standalone) {
        final var builder =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("DSA_generate_parameters_ex");

        // A dependent rule contributes the size without introducing another DSA algorithm.
        final var parameters =
                standalone
                        ? builder.shouldBeDetectedAs(new ValueActionFactory<>("DSA"))
                                .withMethodParameter("*")
                        : builder.withMethodParameter("*");
        final var size =
                parameters
                        .withMethodParameter("*")
                        .shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BIT));
        final var remaining =
                standalone
                        ? size.asChildOfParameterWithId(-1).withMethodParameter("*")
                        : size.withMethodParameter("*");

        // Seed, counters and callback do not describe the generated key.
        return remaining
                .withMethodParameter("*")
                .withMethodParameter("*")
                .withMethodParameter("*")
                .withMethodParameter("*")
                .buildForContext(new KeyContext())
                .inBundle(() -> BUNDLE)
                .withoutDependingDetectionRules();
    }

    // DSA_generate_key(dsa): a key is generated for the parameters of dsa, followed by the
    // signatures made with it

    private static final IDetectionRule<AstNode> DSA_GENERATE_KEY =
            new DetectionRuleBuilder<AstNode>()
                    .createDetectionRule()
                    .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                    .forMethods("DSA_generate_key")
                    .shouldBeDetectedAs(new ValueActionFactory<>("DSA"))
                    .withMethodParameter("*")
                    .addDependingDetectionRules(
                            List.of(parameterGeneration(false), DSA_SIGN, DSA_DO_SIGN))
                    .buildForContext(new PrivateKeyContext(Map.of()))
                    .inBundle(() -> BUNDLE)
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<AstNode>> buildRules() {
        return List.of(
                // Signatures
                DSA_SIGN,
                DSA_DO_SIGN,
                // Key Generation
                DSA_GENERATE_KEY,
                DSA_GENERATE_PARAMETERS_EX);
    }
}
