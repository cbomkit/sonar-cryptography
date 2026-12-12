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

import static com.ibm.plugin.rules.detection.TypeShortcuts.BYTE_ARRAY_TYPE;

import com.ibm.engine.model.context.CipherContext;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.ContextualDetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSet;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.plugin.rules.detection.bc.digest.BcDigests;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.java.api.tree.Tree;

@LibraryVersions(library = "bcprov", note = "every release")
public final class BcOAEPEncoding
        extends ContextualDetectionRuleSet<Tree, AsymmetricCipherOverrides> {

    private static final List<IDetectionRule<Tree>> constructors(
            @Nullable DetectionContext encodingDetectionValueContext,
            @Nullable DetectionContext engineDetectionValueContext) {
        List<IDetectionRule<Tree>> constructorsList = new LinkedList<>();
        DetectionContext context =
                encodingDetectionValueContext != null
                        ? encodingDetectionValueContext
                        : new CipherContext(Map.of("kind", "ENCODING"));

        constructorsList.add(
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectTypes("org.bouncycastle.crypto.encodings.OAEPEncoding")
                        .forConstructor()
                        .shouldBeDetectedAs(new ValueActionFactory<>("OAEPEncoding"))
                        .withMethodParameter("org.bouncycastle.crypto.AsymmetricBlockCipher")
                        .addDependingDetectionRules(
                                RuleSet.of(BcAsymCipherEngine.class)
                                        .withOverrides(engineDetectionValueContext))
                        .buildForContext(context)
                        .inBundle(() -> "Bc")
                        .withDependingDetectionRules(RuleSets.rulesOf(BcAsymCipherInit.class)));

        constructorsList.add(
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectTypes("org.bouncycastle.crypto.encodings.OAEPEncoding")
                        .forConstructor()
                        .shouldBeDetectedAs(new ValueActionFactory<>("OAEPEncoding"))
                        .withMethodParameter("org.bouncycastle.crypto.AsymmetricBlockCipher")
                        .addDependingDetectionRules(
                                RuleSet.of(BcAsymCipherEngine.class)
                                        .withOverrides(engineDetectionValueContext))
                        .withMethodParameter("org.bouncycastle.crypto.Digest")
                        .addDependingDetectionRules(RuleSets.rulesOf(BcDigests.class))
                        .buildForContext(context)
                        .inBundle(() -> "Bc")
                        .withDependingDetectionRules(RuleSets.rulesOf(BcAsymCipherInit.class)));

        constructorsList.add(
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectTypes("org.bouncycastle.crypto.encodings.OAEPEncoding")
                        .forConstructor()
                        .shouldBeDetectedAs(new ValueActionFactory<>("OAEPEncoding"))
                        .withMethodParameter("org.bouncycastle.crypto.AsymmetricBlockCipher")
                        .addDependingDetectionRules(
                                RuleSet.of(BcAsymCipherEngine.class)
                                        .withOverrides(engineDetectionValueContext))
                        .withMethodParameter("org.bouncycastle.crypto.Digest")
                        .addDependingDetectionRules(RuleSets.rulesOf(BcDigests.class))
                        .withMethodParameter(BYTE_ARRAY_TYPE)
                        .buildForContext(context)
                        .inBundle(() -> "Bc")
                        .withDependingDetectionRules(RuleSets.rulesOf(BcAsymCipherInit.class)));

        constructorsList.add(
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectTypes("org.bouncycastle.crypto.encodings.OAEPEncoding")
                        .forConstructor()
                        .shouldBeDetectedAs(new ValueActionFactory<>("OAEPEncoding"))
                        .withMethodParameter("org.bouncycastle.crypto.AsymmetricBlockCipher")
                        .addDependingDetectionRules(
                                RuleSet.of(BcAsymCipherEngine.class)
                                        .withOverrides(engineDetectionValueContext))
                        .withMethodParameter("org.bouncycastle.crypto.Digest") // hash
                        .addDependingDetectionRules(RuleSets.rulesOf(BcDigests.class))
                        .withMethodParameter("org.bouncycastle.crypto.Digest") // mgf1Hash
                        .addDependingDetectionRules(
                                RuleSet.of(BcDigests.class)
                                        .withOverrides(new DigestContext(Map.of("kind", "MGF1"))))
                        .withMethodParameter(BYTE_ARRAY_TYPE)
                        .buildForContext(context)
                        .inBundle(() -> "Bc")
                        .withDependingDetectionRules(RuleSets.rulesOf(BcAsymCipherInit.class)));

        return constructorsList;
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules(@Nullable AsymmetricCipherOverrides overrides) {
        return constructors(
                overrides == null ? null : overrides.encoding(),
                overrides == null ? null : overrides.engine());
    }
}
