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
package com.ibm.plugin.rules.detection.openssl.digest;

import com.ibm.engine.language.cxx.CxxLanguageTranslation;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.ContextualDetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.sonar.cxx.sslr.api.AstNode;
import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Detection rules for OpenSSL EVP SHA-2 family message digest algorithm specifiers.
 *
 * <p>Covers SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, and SHA-512/256.
 */
@SuppressWarnings("java:S1192")
public final class OpenSSLEvpMessageDigestSha2
        extends ContextualDetectionRuleSet<AstNode, DigestContext> {

    private static final String BUNDLE = "OpenSSL";

    @Nonnull
    @Override
    protected List<IDetectionRule<AstNode>> buildRules(@Nullable DigestContext override) {
        final DigestContext context = override == null ? new DigestContext() : override;

        // Build each digest directly in the requested role, without copying a completed rule.
        return List.of(
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_sha224")
                        .shouldBeDetectedAs(new ValueActionFactory<>("SHA-224"))
                        .withoutParameters()
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules(),
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_sha256")
                        .shouldBeDetectedAs(new ValueActionFactory<>("SHA-256"))
                        .withoutParameters()
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules(),
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_sha384")
                        .shouldBeDetectedAs(new ValueActionFactory<>("SHA-384"))
                        .withoutParameters()
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules(),
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_sha512")
                        .shouldBeDetectedAs(new ValueActionFactory<>("SHA-512"))
                        .withoutParameters()
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules(),
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_sha512_224")
                        .shouldBeDetectedAs(new ValueActionFactory<>("SHA-512/224"))
                        .withoutParameters()
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules(),
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_sha512_256")
                        .shouldBeDetectedAs(new ValueActionFactory<>("SHA-512/256"))
                        .withoutParameters()
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules());
    }
}
