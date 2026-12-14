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
package com.ibm.plugin.rules.detection.bc.signer;

import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

@LibraryVersions(library = "bcprov", note = "every release")
public final class BcSigner extends DetectionRuleSet<Tree> {

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(
                        RuleSets.rulesOf(BcDSADigestSigner.class).stream(),
                        RuleSets.rulesOf(BcGenericSigner.class).stream(),
                        RuleSets.rulesOf(BcISO9796d2Signer.class).stream(),
                        RuleSets.rulesOf(BcISO9796d2PSSSigner.class).stream(),
                        RuleSets.rulesOf(BcPQCSigner.class).stream(),
                        RuleSets.rulesOf(BcPSSSigner.class).stream(),
                        RuleSets.rulesOf(BcRSADigestSigner.class).stream(),
                        RuleSets.rulesOf(BcSimpleSigner.class).stream(),
                        RuleSets.rulesOf(BcSM2Signer.class).stream(),
                        RuleSets.rulesOf(BcX931Signer.class).stream(),
                        RuleSets.rulesOf(BcMLDSASigner.class).stream(),
                        RuleSets.rulesOf(BcHashMLDSASigner.class).stream(),
                        RuleSets.rulesOf(BcHashSLHDSASigner.class).stream(),
                        RuleSets.rulesOf(BcHashBasedSigner.class).stream())
                .flatMap(i -> i)
                .toList();
    }
}
