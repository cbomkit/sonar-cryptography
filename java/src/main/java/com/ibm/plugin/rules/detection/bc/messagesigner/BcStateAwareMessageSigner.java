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
package com.ibm.plugin.rules.detection.bc.messagesigner;

import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.plugin.rules.detection.bc.digest.BcDigests;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/** Detects the construction of the Bouncy Castle {@code StateAwareMessageSigner}s. */
@LibraryVersions(library = "bcprov", note = "every release")
public final class BcStateAwareMessageSigner extends DetectionRuleSet<Tree> {

    @LibraryVersions(
            library = "bcprov",
            until = "1.87",
            note = "moved to crypto.signers, matched by BcHashBasedSigner")
    static final class Until187 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return Stream.of("XMSSMTSigner", "XMSSSigner")
                    .map(signer ->
                            new DetectionRuleBuilder<Tree>()
                                    .createDetectionRule()
                                    .forObjectTypes("org.bouncycastle.pqc.crypto.xmss." + signer)
                                    .forConstructor()
                                    .shouldBeDetectedAs(new ValueActionFactory<>(signer))
                                    .withoutParameters()
                                    .buildForContext(
                                            new SignatureContext(Map.of("kind", "MESSAGE_SIGNER")))
                                    .inBundle(() -> "Bc")
                                    .withDependingDetectionRules(
                                            RuleSets.rulesOf(BcMessageSignerInit.class)))
                    .toList();
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.82", note = "pqc.legacy.crypto removed")
    static final class Until182 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(
                    new DetectionRuleBuilder<Tree>()
                            .createDetectionRule()
                            .forObjectTypes(
                                    "org.bouncycastle.pqc.legacy.crypto.gmss.GMSSStateAwareSigner")
                            .forConstructor()
                            .shouldBeDetectedAs(new ValueActionFactory<>("GMSSStateAwareSigner"))
                            .withMethodParameter("org.bouncycastle.crypto.Digest")
                            .addDependingDetectionRules(RuleSets.rulesOf(BcDigests.class))
                            .buildForContext(new SignatureContext(Map.of("kind", "MESSAGE_SIGNER")))
                            .inBundle(() -> "Bc")
                            .withDependingDetectionRules(
                                    RuleSets.rulesOf(BcMessageSignerInit.class)));
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(Until182.class, Until187.class)
                .flatMap(set -> RuleSets.rulesOf(set).stream())
                .toList();
    }
}
