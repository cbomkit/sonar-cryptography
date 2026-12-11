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
import com.ibm.engine.rule.RuleSet;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.plugin.rules.detection.openssl.legacy.OpenSSLNidLookupFactory;
import com.sonar.cxx.sslr.api.AstNode;
import java.util.List;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Detection rules for OpenSSL EVP message digest algorithm specifiers.
 *
 * <p>These rules detect calls to OpenSSL functions that return EVP_MD pointers, identifying the
 * specific hash algorithm being used. Each function (e.g., {@code EVP_sha256()}) maps to a known
 * digest algorithm name.
 *
 * <p>Per-family digest specifiers with multiple variants live in their own {@code
 * OpenSSLEvpMessageDigest<Family>} classes (MD, SHA-2, SHA-3/SHAKE, BLAKE2); this class holds the
 * remaining single-variant digests (SHA-1, RIPEMD, Whirlpool, SM3, combined/special digests) and
 * the digests selected by name or NID ({@code EVP_MD_fetch}, {@code EVP_get_digestbyname}, {@code
 * EVP_get_digestbynid}, {@code EVP_Q_digest}), and aggregates every family's rules in {@link
 * #buildRules(DigestContext)}. The digest given to {@code EVP_DigestInit} and the other functions
 * that take an {@code EVP_MD} is reported where it is created.
 */
@SuppressWarnings("java:S1192")
public final class OpenSSLEvpMessageDigest
        extends ContextualDetectionRuleSet<AstNode, DigestContext> {

    private static final String BUNDLE = "OpenSSL";

    @Nonnull
    @Override
    protected List<IDetectionRule<AstNode>> buildRules(@Nullable DigestContext override) {
        final DigestContext context = override == null ? new DigestContext() : override;

        // Every family uses the same role, including getters and algorithms selected by name.
        return Stream.of(
                        RuleSet.of(OpenSSLEvpMessageDigestMd.class).withOverrides(context).stream(),
                        RuleSet.of(OpenSSLEvpMessageDigestSha2.class)
                                .withOverrides(context)
                                .stream(),
                        RuleSet.of(OpenSSLEvpMessageDigestSha3.class)
                                .withOverrides(context)
                                .stream(),
                        RuleSet.of(OpenSSLEvpMessageDigestBlake2.class)
                                .withOverrides(context)
                                .stream(),
                        directRules(context).stream())
                .flatMap(stream -> stream)
                .toList();
    }

    @Nonnull
    private static List<IDetectionRule<AstNode>> directRules(@Nonnull DigestContext context) {
        return List.of(
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_sha1")
                        .shouldBeDetectedAs(new ValueActionFactory<>("SHA-1"))
                        .withoutParameters()
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules(),
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_ripemd160")
                        .shouldBeDetectedAs(new ValueActionFactory<>("RIPEMD160"))
                        .withoutParameters()
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules(),
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_whirlpool")
                        .shouldBeDetectedAs(new ValueActionFactory<>("WHIRLPOOL"))
                        .withoutParameters()
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules(),
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_sm3")
                        .shouldBeDetectedAs(new ValueActionFactory<>("SM3"))
                        .withoutParameters()
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules(),
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_md5_sha1")
                        .shouldBeDetectedAs(new ValueActionFactory<>("MD5-SHA1"))
                        .withoutParameters()
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules(),
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_md_null")
                        .shouldBeDetectedAs(new ValueActionFactory<>("NULL"))
                        .withoutParameters()
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules(),
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_MD_fetch")
                        .withMethodParameter("*")
                        .withMethodParameter("*")
                        .shouldBeDetectedAs(
                                new OpenSSLNameCanonicalizerFactory(
                                        OpenSSLNameCanonicalizerFactory.DIGEST_NAMES))
                        .withMethodParameter("*")
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules(),
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_get_digestbyname")
                        .withMethodParameter("*")
                        .shouldBeDetectedAs(
                                new OpenSSLNameCanonicalizerFactory(
                                        OpenSSLNameCanonicalizerFactory.DIGEST_NAMES))
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules(),
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_get_digestbynid")
                        .withMethodParameter("*")
                        .shouldBeDetectedAs(
                                new OpenSSLNidLookupFactory(
                                        OpenSSLNidLookupFactory.DIGEST_BY_CODE,
                                        OpenSSLNidLookupFactory.DIGEST_BY_NAME))
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules(),
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_Q_digest")
                        .withMethodParameter("*")
                        .withMethodParameter("*")
                        .shouldBeDetectedAs(
                                new OpenSSLNameCanonicalizerFactory(
                                        OpenSSLNameCanonicalizerFactory.DIGEST_NAMES))
                        .withMethodParameter("*")
                        .withMethodParameter("*")
                        .withMethodParameter("*")
                        .withMethodParameter("*")
                        .withMethodParameter("*")
                        .buildForContext(context)
                        .inBundle(() -> BUNDLE)
                        .withoutDependingDetectionRules());
    }
}
