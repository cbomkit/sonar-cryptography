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
package com.ibm.plugin.rules.detection.bc.signer;

import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Detects the stateful hash-based signers that Bouncy Castle 1.86 added under {@code
 * crypto.signers}. Unlike their {@code pqc.crypto} counterparts, which are {@code MessageSigner}s,
 * these implement {@code Signer}, so they are initialised through {@link BcSignerInit}.
 *
 * <p>They are reported with the same names as the {@code pqc.crypto} signers, so that both map to
 * the same algorithm.
 */
@LibraryVersions(library = "bcprov", since = "1.86", note = "copied to crypto.signers")
public final class BcHashBasedSigner extends DetectionRuleSet<Tree> {

    private static final List<String> SIGNERS =
            List.of("LMSSigner", "HSSSigner", "XMSSSigner", "XMSSMTSigner");

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return SIGNERS.stream()
                .map(signer ->
                        new DetectionRuleBuilder<Tree>()
                                .createDetectionRule()
                                .forObjectExactTypes("org.bouncycastle.crypto.signers." + signer)
                                .forConstructor()
                                .shouldBeDetectedAs(new ValueActionFactory<>(signer))
                                .withoutParameters()
                                .buildForContext(
                                        new SignatureContext(Map.of("kind", "MESSAGE_SIGNER")))
                                .inBundle(() -> "Bc")
                                .withDependingDetectionRules(RuleSets.rulesOf(BcSignerInit.class)))
                .toList();
    }
}
