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
package com.ibm.plugin.rules.detection.bc.asymmetricblockcipher;

import com.ibm.engine.model.context.CipherContext;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.ContextualDetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSet;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Detects the construction of the Bouncy Castle {@code AsymmetricBlockCipher} engines, and follows
 * the {@code init} call on each. An engine wrapped by an encoding is reported in the context that
 * encoding asks for.
 */
@LibraryVersions(library = "bcprov", note = "every release")
public final class BcAsymCipherEngine extends ContextualDetectionRuleSet<Tree, DetectionContext> {

    public static final List<String> blockCiphers =
            List.of(
                    "ElGamalEngine",
                    "NaccacheSternEngine",
                    "RSABlindedEngine",
                    "RSABlindingEngine",
                    "RSAEngine");

    @LibraryVersions(library = "bcprov", until = "1.82", note = "pqc.legacy.crypto removed")
    static final class Until182 extends ContextualDetectionRuleSet<Tree, DetectionContext> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules(@Nullable DetectionContext context) {
            return List.of(
                    constructor(
                            "org.bouncycastle.pqc.legacy.crypto.ntru.NTRUEngine",
                            contextOrDefault(context)));
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules(@Nullable DetectionContext context) {
        final DetectionContext engineContext = contextOrDefault(context);
        return Stream.concat(
                        blockCiphers.stream()
                                .map(engine ->
                                        constructor(
                                                "org.bouncycastle.crypto.engines." + engine,
                                                engineContext)),
                        RuleSet.of(Until182.class).withOverrides(context).stream())
                .toList();
    }

    @Nonnull
    private static DetectionContext contextOrDefault(@Nullable DetectionContext context) {
        return context != null
                ? context
                : new CipherContext(Map.of("kind", "ASYMMETRIC_CIPHER_ENGINE"));
    }

    @Nonnull
    private static IDetectionRule<Tree> constructor(
            @Nonnull String engine, @Nonnull DetectionContext context) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(engine)
                .forConstructor()
                .shouldBeDetectedAs(
                        new ValueActionFactory<>(engine.substring(engine.lastIndexOf('.') + 1)))
                .withoutParameters()
                .buildForContext(context)
                .inBundle(() -> "Bc")
                .withDependingDetectionRules(RuleSets.rulesOf(BcAsymCipherInit.class));
    }
}
