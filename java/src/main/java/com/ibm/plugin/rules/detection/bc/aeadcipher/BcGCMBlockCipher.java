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
package com.ibm.plugin.rules.detection.bc.aeadcipher;

import com.ibm.engine.model.context.CipherContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSet;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.plugin.rules.detection.bc.blockcipher.BcBlockCipherAndEngines;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

@LibraryVersions(library = "bcprov", note = "every release")
public final class BcGCMBlockCipher extends DetectionRuleSet<Tree> {

    private static final String MODE = "GCMBlockCipher";

    private static final IDetectionRule<Tree> NEW_INSTANCE_1 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("org.bouncycastle.crypto.modes." + MODE)
                    .forMethods("newInstance")
                    .shouldBeDetectedAs(new ValueActionFactory<>(MODE))
                    .withMethodParameter("org.bouncycastle.crypto.BlockCipher")
                    .addDependingDetectionRules(
                            RuleSet.of(BcBlockCipherAndEngines.class)
                                    .withOverrides(
                                            new CipherContext(
                                                    Map.of(
                                                            "kind",
                                                            "BLOCK_CIPHER_ENGINE_FOR_AEAD"))))
                    .buildForContext(new CipherContext(Map.of("kind", "AEAD_BLOCK_CIPHER")))
                    .inBundle(() -> "Bc")
                    .withDependingDetectionRules(RuleSets.rulesOf(BcAEADCipherInit.class));

    private static final IDetectionRule<Tree> NEW_INSTANCE_2 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("org.bouncycastle.crypto.modes." + MODE)
                    .forMethods("newInstance")
                    .shouldBeDetectedAs(new ValueActionFactory<>(MODE))
                    .withMethodParameter("org.bouncycastle.crypto.BlockCipher")
                    .addDependingDetectionRules(
                            RuleSet.of(BcBlockCipherAndEngines.class)
                                    .withOverrides(
                                            new CipherContext(
                                                    Map.of(
                                                            "kind",
                                                            "BLOCK_CIPHER_ENGINE_FOR_AEAD"))))
                    .withMethodParameter("org.bouncycastle.crypto.modes.gcm.GCMMultiplier")
                    .buildForContext(new CipherContext(Map.of("kind", "AEAD_BLOCK_CIPHER")))
                    .inBundle(() -> "Bc")
                    .withDependingDetectionRules(RuleSets.rulesOf(BcAEADCipherInit.class));

    private static final IDetectionRule<Tree> CONSTRUCTOR_1 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("org.bouncycastle.crypto.modes." + MODE)
                    .forConstructor()
                    .shouldBeDetectedAs(new ValueActionFactory<>(MODE))
                    .withMethodParameter("org.bouncycastle.crypto.BlockCipher")
                    .addDependingDetectionRules(
                            RuleSet.of(BcBlockCipherAndEngines.class)
                                    .withOverrides(
                                            new CipherContext(
                                                    Map.of(
                                                            "kind",
                                                            "BLOCK_CIPHER_ENGINE_FOR_AEAD"))))
                    .buildForContext(new CipherContext(Map.of("kind", "AEAD_BLOCK_CIPHER")))
                    .inBundle(() -> "Bc")
                    .withDependingDetectionRules(RuleSets.rulesOf(BcAEADCipherInit.class));

    private static final IDetectionRule<Tree> CONSTRUCTOR_2 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("org.bouncycastle.crypto.modes." + MODE)
                    .forConstructor()
                    .shouldBeDetectedAs(new ValueActionFactory<>(MODE))
                    .withMethodParameter("org.bouncycastle.crypto.BlockCipher")
                    .addDependingDetectionRules(
                            RuleSet.of(BcBlockCipherAndEngines.class)
                                    .withOverrides(
                                            new CipherContext(
                                                    Map.of(
                                                            "kind",
                                                            "BLOCK_CIPHER_ENGINE_FOR_AEAD"))))
                    .withMethodParameter("org.bouncycastle.crypto.modes.gcm.GCMMultiplier")
                    .buildForContext(new CipherContext(Map.of("kind", "AEAD_BLOCK_CIPHER")))
                    .inBundle(() -> "Bc")
                    .withDependingDetectionRules(RuleSets.rulesOf(BcAEADCipherInit.class));

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(NEW_INSTANCE_1, NEW_INSTANCE_2, CONSTRUCTOR_1, CONSTRUCTOR_2);
    }
}
