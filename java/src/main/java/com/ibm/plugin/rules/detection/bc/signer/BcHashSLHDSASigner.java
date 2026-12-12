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
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Detects the construction of the Bouncy Castle {@code HashSLHDSASigner}, in {@code
 * pqc.crypto.slhdsa} and in the copy Bouncy Castle 1.84 added under {@code crypto.signers}.
 */
@LibraryVersions(library = "bcprov", note = "every release")
public final class BcHashSLHDSASigner extends DetectionRuleSet<Tree> {

    @LibraryVersions(
            library = "bcprov",
            since = "1.79",
            until = "1.86",
            note = "removed from pqc.crypto.slhdsa")
    static final class From179Until186 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(constructor("org.bouncycastle.pqc.crypto.slhdsa.HashSLHDSASigner"));
        }
    }

    @LibraryVersions(library = "bcprov", since = "1.84", note = "copied to crypto.signers")
    static final class Since184 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(constructor("org.bouncycastle.crypto.signers.HashSLHDSASigner"));
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(From179Until186.class, Since184.class)
                .flatMap(set -> RuleSets.rulesOf(set).stream())
                .toList();
    }

    @Nonnull
    private static IDetectionRule<Tree> constructor(@Nonnull String type) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(type)
                .forConstructor()
                .shouldBeDetectedAs(new ValueActionFactory<>("HashSLHDSASigner"))
                .withoutParameters()
                .buildForContext(new SignatureContext())
                .inBundle(() -> "Bc")
                .withDependingDetectionRules(RuleSets.rulesOf(BcSignerInit.class));
    }
}
