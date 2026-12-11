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
package com.ibm.plugin.rules.detection.openssl.keygen;

import com.ibm.engine.language.cxx.CxxLanguageTranslation;
import com.ibm.engine.model.Size;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.model.factory.KeySizeFactory;
import com.ibm.engine.model.factory.SaltSizeFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.ContextualDetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSet;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.plugin.rules.detection.openssl.digest.OpenSSLEvpMessageDigest;
import com.ibm.plugin.rules.detection.openssl.digest.OpenSSLNameCanonicalizerFactory;
import com.ibm.plugin.translation.translator.contexts.CxxDigestContextTranslator;
import com.ibm.plugin.translation.translator.contexts.CxxSignatureContextTranslator;
import com.sonar.cxx.sslr.api.AstNode;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * RSA key-generation settings, built either as children of a known key context or as independent
 * RSA-PSS findings. The standalone rules also cover contexts whose creation is outside the analyzed
 * code. A null override uses the dependent settings for {@link OpenSSLEvpKeyGen}.
 */
public final class OpenSSLEvpKeyGenRsa
        extends ContextualDetectionRuleSet<AstNode, OpenSSLEvpKeyGenRsa.Reporting> {

    private static final String BUNDLE = "OpenSSL";

    /** Whether the settings contribute to a parent key finding or identify RSA-PSS themselves. */
    public enum Reporting {
        KEY_CONTEXT,
        STANDALONE
    }

    private static final IDetectionRule<AstNode> EVP_RSA_KEYGEN_BITS =
            new DetectionRuleBuilder<AstNode>()
                    .createDetectionRule()
                    .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                    .forMethods("EVP_PKEY_CTX_set_rsa_keygen_bits")
                    .withMethodParameter("*")
                    .withMethodParameter("*")
                    .shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BIT))
                    .buildForContext(new KeyContext())
                    .inBundle(() -> BUNDLE)
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<AstNode>> buildRules(@Nullable Reporting reporting) {
        final boolean standalone = reporting == Reporting.STANDALONE;

        // Both entry points declare the same arguments and choose their nesting during
        // construction.
        final List<IDetectionRule<AstNode>> pssSettings =
                List.of(
                        digestSetting(
                                "EVP_PKEY_CTX_set_rsa_pss_keygen_md",
                                new DigestContext(),
                                standalone),
                        digestSetting(
                                "EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md",
                                new DigestContext(
                                        Map.of(
                                                CxxDigestContextTranslator.KIND,
                                                CxxDigestContextTranslator.MGF1_KIND)),
                                standalone),
                        namedDigestSetting(
                                "EVP_PKEY_CTX_set_rsa_pss_keygen_md_name", false, standalone),
                        namedDigestSetting(
                                "EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md_name", true, standalone),
                        saltLengthSetting(standalone));

        // A size alone cannot identify an RSA-PSS scheme, so it belongs only to a known key
        // context.
        return standalone
                ? pssSettings
                : Stream.concat(Stream.of(EVP_RSA_KEYGEN_BITS), pssSettings.stream()).toList();
    }

    @Nonnull
    private static IDetectionRule.ParametersFactoryBuilder<AstNode> setting(
            @Nonnull String method, boolean standalone) {
        final var builder =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods(method);

        // RSA-PSS-specific setters identify the scheme even when no context creation was detected.
        return standalone
                ? builder.shouldBeDetectedAs(new ValueActionFactory<>("RSA-PSS"))
                        .withMethodParameter("*")
                : builder.withMethodParameter("*");
    }

    @Nonnull
    private static IDetectionRule<AstNode> digestSetting(
            @Nonnull String method, @Nonnull DigestContext digestContext, boolean standalone) {
        return setting(method, standalone)
                .withMethodParameter("*")
                .addDependingDetectionRules(
                        RuleSet.of(OpenSSLEvpMessageDigest.class).withOverrides(digestContext))
                .buildForContext(standalone ? new SignatureContext() : new KeyContext())
                .inBundle(() -> BUNDLE)
                .withoutDependingDetectionRules();
    }

    @Nonnull
    private static IDetectionRule<AstNode> namedDigestSetting(
            @Nonnull String method, boolean mgf1, boolean standalone) {
        // The standalone action denotes RSA-PSS; its algorithm parameter denotes the digest.
        final DetectionContext context =
                standalone
                        ? new SignatureContext(
                                Map.of(
                                        CxxSignatureContextTranslator.KIND,
                                        mgf1
                                                ? CxxSignatureContextTranslator
                                                        .MGF1_DIGEST_NAME_KIND
                                                : CxxSignatureContextTranslator.DIGEST_NAME_KIND))
                        : new DigestContext(
                                mgf1
                                        ? Map.of(
                                                CxxDigestContextTranslator.KIND,
                                                CxxDigestContextTranslator.MGF1_KIND)
                                        : Map.of());
        final var value =
                setting(method, standalone)
                        .withMethodParameter("*")
                        .shouldBeDetectedAs(
                                new OpenSSLNameCanonicalizerFactory(
                                        OpenSSLNameCanonicalizerFactory.DIGEST_NAMES));

        // Place a named digest below its standalone action. Only the md_name API takes properties.
        final IDetectionRule.AddBundleDetectionRuleBuilder<AstNode> rule;
        if (standalone) {
            final var child = value.asChildOfParameterWithId(-1);
            rule =
                    mgf1
                            ? child.buildForContext(context)
                            : child.withMethodParameter("*").buildForContext(context);
        } else {
            rule =
                    mgf1
                            ? value.buildForContext(context)
                            : value.withMethodParameter("*").buildForContext(context);
        }
        return rule.inBundle(() -> BUNDLE).withoutDependingDetectionRules();
    }

    @Nonnull
    private static IDetectionRule<AstNode> saltLengthSetting(boolean standalone) {
        final var value =
                setting("EVP_PKEY_CTX_set_rsa_pss_keygen_saltlen", standalone)
                        .withMethodParameter("*")
                        .shouldBeDetectedAs(new SaltSizeFactory<>(Size.UnitType.BYTE));

        // A dependent salt length attaches to its key; a standalone one attaches to its scheme.
        final var rule =
                standalone
                        ? value.asChildOfParameterWithId(-1).buildForContext(new SignatureContext())
                        : value.buildForContext(new KeyContext());
        return rule.inBundle(() -> BUNDLE).withoutDependingDetectionRules();
    }
}
