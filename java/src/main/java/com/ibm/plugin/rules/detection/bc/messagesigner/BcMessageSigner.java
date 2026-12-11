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

import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSet;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.plugin.rules.detection.bc.BouncyCastleInfoMap;
import com.ibm.plugin.rules.detection.bc.digest.BcDigests;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

public final class BcMessageSigner extends DetectionRuleSet<Tree> {

    private static BouncyCastleInfoMap infoMap = new BouncyCastleInfoMap();

    static {
        /*
         * List of classes implementing MessageSigner (but not StateAwareMessageSigner)
         * with a simple constructor (empty or containing non-relevant parameters)
         */
        infoMap.putKey("DilithiumSigner")
                .putType("org.bouncycastle.pqc.crypto.crystals.dilithium.");
        infoMap.putKey("FalconSigner").putType("org.bouncycastle.pqc.crypto.falcon.");
        infoMap.putKey("GeMSSSigner").putType("org.bouncycastle.pqc.crypto.gemss.");
        infoMap.putKey("GMSSSigner" /* only constructor with parameter */)
                .putType("org.bouncycastle.pqc.legacy.crypto.gmss.");
        infoMap.putKey("HSSSigner").putType("org.bouncycastle.pqc.crypto.lms.");
        infoMap.putKey("LMSSigner").putType("org.bouncycastle.pqc.crypto.lms.");
        infoMap.putKey("PicnicSigner").putType("org.bouncycastle.pqc.crypto.picnic.");
        infoMap.putKey("QTESLASigner")
                // .putName("qTESLA")
                .putType("org.bouncycastle.pqc.legacy.crypto.qtesla.");
        infoMap.putKey("RainbowSigner").putType("org.bouncycastle.pqc.crypto.rainbow.");
        infoMap.putKey("SPHINCSPlusSigner")
                // .putName("SPHINCS+")
                .putType("org.bouncycastle.pqc.crypto.sphincsplus.");
        infoMap.putKey("MayoSigner").putType("org.bouncycastle.pqc.crypto.mayo.");
        infoMap.putKey("SnovaSigner").putType("org.bouncycastle.pqc.crypto.snova.");
    }

    // GeMSS moved under pqc.legacy in Bouncy Castle 1.81
    private static final String GEMSS_LEGACY = "org.bouncycastle.pqc.legacy.crypto.gemss.";

    private static @Nonnull List<IDetectionRule<Tree>> simpleConstructors() {
        List<IDetectionRule<Tree>> constructorsList = new LinkedList<>();

        for (Map.Entry<String, BouncyCastleInfoMap.Info> entry : infoMap.entrySet()) {
            String signer = entry.getKey();
            String type = entry.getValue().getType();
            final String[] types =
                    signer.equals("GeMSSSigner")
                            ? new String[] {type + signer, GEMSS_LEGACY + signer}
                            : new String[] {type + signer};
            constructorsList.add(
                    new DetectionRuleBuilder<Tree>()
                            .createDetectionRule()
                            .forObjectTypes(types)
                            .forConstructor()
                            .shouldBeDetectedAs(new ValueActionFactory<>(signer))
                            // We want to capture all possible constructors (some have arguments)
                            .withAnyParameters()
                            .buildForContext(new SignatureContext(Map.of("kind", "MESSAGE_SIGNER")))
                            .inBundle(() -> "Bc")
                            .withDependingDetectionRules(
                                    RuleSets.rulesOf(BcMessageSignerInit.class)));
        }
        return constructorsList;
    }

    private static @Nonnull List<IDetectionRule<Tree>> specialConstructors() {
        List<IDetectionRule<Tree>> constructorsList = new LinkedList<>();

        constructorsList.add(
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectTypes("org.bouncycastle.pqc.crypto.sphincs.SPHINCS256Signer")
                        .forConstructor()
                        .shouldBeDetectedAs(new ValueActionFactory<>("SPHINCS256Signer"))
                        .withMethodParameter("org.bouncycastle.crypto.Digest")
                        .addDependingDetectionRules(
                                RuleSet.of(BcDigests.class)
                                        .withOverrides(
                                                new DigestContext(
                                                        Map.of("kind", "ASSET_COLLECTION"))))
                        .withMethodParameter("org.bouncycastle.crypto.Digest")
                        .addDependingDetectionRules(
                                RuleSet.of(BcDigests.class)
                                        .withOverrides(
                                                new DigestContext(
                                                        Map.of("kind", "ASSET_COLLECTION"))))
                        .buildForContext(new SignatureContext(Map.of("kind", "MESSAGE_SIGNER")))
                        .inBundle(() -> "Bc")
                        .withDependingDetectionRules(RuleSets.rulesOf(BcMessageSignerInit.class)));

        // Bouncy Castle 1.82 added a copy of the SLH-DSA signer under crypto.signers
        constructorsList.add(
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectTypes(
                                "org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner",
                                "org.bouncycastle.crypto.signers.SLHDSASigner")
                        .forConstructor()
                        .shouldBeDetectedAs(new ValueActionFactory<>("SLHDSASigner"))
                        .withoutParameters()
                        .buildForContext(new SignatureContext(Map.of("kind", "MESSAGE_SIGNER")))
                        .inBundle(() -> "Bc")
                        .withDependingDetectionRules(RuleSets.rulesOf(BcMessageSignerInit.class)));

        return constructorsList;
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(
                        simpleConstructors().stream(),
                        specialConstructors().stream(),
                        RuleSets.rulesOf(BcStateAwareMessageSigner.class).stream())
                .flatMap(i -> i)
                .toList();
    }
}
